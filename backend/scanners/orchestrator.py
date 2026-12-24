"""Runs the engines of one scan in order and records what each of them really did.

Rules: an engine that fails never sinks the others; results are saved after every phase; in proxy/onion mode
nothing that cannot use the proxy is started; the outcome of each engine ends up in summary["engine_status"].
"""

import asyncio
import inspect
import json
import threading
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from backend.crypto import open_value
from backend.database import (
    compute_risk, get_db_connection, get_settings, insert_findings, severity_counts,
)
from backend.scanners.common import EngineStatus, parse_targets
from backend.scanners.deduplicator import consolidate_findings
from backend.scanners.internal_ad_engine import execute_internal_ad_modules
from backend.scanners.nat_guard import (
    check_targets_nat_loopback,
    query_external_wan_internetdb,
    filter_loopback_artifacts,
)
from backend.scanners.native_engine import (
    COMMON_PORTS, discover_web_urls, run_native_net_scan, run_native_ssl_scan, run_native_web_scan,
)
from backend.scanners.nmap_engine import UNKNOWN_OS, detect_nmap, parse_ports, run_nmap_scan
from backend.scanners.nuclei_engine import run_nuclei_scan
from backend.scanners.osint_engine import run_external_osint
from backend.scanners.recon_engine import run_feroxbuster_scan, run_subraptor_pipeline
from backend.scanners.scan_run import ScanRun, ScanStopped
from backend.scanners.tech_cve_engine import run_cve_intel_correlation, run_tech_fingerprint
from backend.scanners.tor_engine import (
    confirm_tor_exit,
    ensure_tor_running,
    get_proxy_exit_ip,
    rotate_tor_circuit,
    validate_proxy_url,
)
from backend.scanners.zap_engine import run_zap_scan

STOP_FLAGS: Dict[int, bool] = {}
SCAN_THREADS: Dict[int, threading.Thread] = {}
SCAN_CONCURRENCY_SEM = threading.Semaphore(3)
_EPHEMERAL_SCAN_SECRETS: Dict[int, Dict[str, str]] = {}
_EPHEMERAL_SECRETS_LOCK = threading.Lock()

# How long an engine asked to stop may take to hand over its partial results before it is cancelled
_STOP_GRACE_SEC = 10.0
_NATIVE_PHASES = ("native_net", "native_ssl", "native_web")
_KNOWN_ENGINES = {"native", *_NATIVE_PHASES, "nmap", "nuclei", "zap", "internal_ad"}


def store_ephemeral_scan_secrets(scan_id: int, secrets_map: Dict[str, str]) -> None:
    """Hold sensitive per-scan credentials in memory only until the scan worker pops them."""
    if not secrets_map:
        return
    with _EPHEMERAL_SECRETS_LOCK:
        _EPHEMERAL_SCAN_SECRETS[int(scan_id)] = dict(secrets_map)


def _pop_ephemeral_scan_secrets(scan_id: int) -> Dict[str, str]:
    with _EPHEMERAL_SECRETS_LOCK:
        return _EPHEMERAL_SCAN_SECRETS.pop(int(scan_id), {})


def start_scan_in_background(scan_id: int) -> None:
    STOP_FLAGS[scan_id] = False

    def _worker():
        try:
            with SCAN_CONCURRENCY_SEM:
                if not STOP_FLAGS.get(scan_id, False):
                    asyncio.run(run_scan_pipeline(scan_id))
        except Exception as exc:
            print(f"[SCAN #{scan_id}] worker error: {type(exc).__name__}: {str(exc)[:200]}")
        finally:
            # Also when the scan was stopped while still queued: credentials must not outlive it
            _pop_ephemeral_scan_secrets(scan_id)
            SCAN_THREADS.pop(scan_id, None)
            STOP_FLAGS.pop(scan_id, None)

    t = threading.Thread(target=_worker, daemon=True, name=f"scan-{scan_id}")
    SCAN_THREADS[scan_id] = t
    t.start()


def stop_scan(scan_id: int) -> bool:
    if scan_id in SCAN_THREADS:
        STOP_FLAGS[scan_id] = True
    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute("""
                UPDATE scans
                SET status = 'stopped', current_task = ?, completed_at = ?
                WHERE id = ? AND status IN ('running', 'queued');
            """, ("Scansione interrotta dall'utente.", datetime.now(timezone.utc).isoformat(), scan_id))
            return cur.rowcount > 0
    finally:
        conn.close()


class _LocalRun(ScanRun):
    """ScanRun that also reacts to STOP_FLAGS and never moves the progress bar backwards."""

    def __init__(self, scan_id: int) -> None:
        super().__init__(scan_id)
        self._pct = 0
        self._thread = threading.get_ident()

    def stopped(self) -> bool:
        if STOP_FLAGS.get(self.scan_id):
            self._stopped = True
        if threading.get_ident() != self._thread:
            return self._stopped  # the SQLite connection belongs to the scan thread
        return super().stopped()

    def log(self, level: str, msg: str) -> None:
        self.logs.append({"time": datetime.now().strftime("%H:%M:%S"), "level": level, "msg": str(msg)[:2000]})
        del self.logs[:-1000]
        if threading.get_ident() != self._thread:
            return
        try:
            with self.conn:
                self.conn.execute("UPDATE scans SET logs_json = ? WHERE id = ?;", (json.dumps(self.logs), self.scan_id))
        except Exception as exc:
            print(f"[SCAN #{self.scan_id}] log not saved: {type(exc).__name__}")

    def progress(self, pct: int, task: str) -> None:
        self._pct = max(self._pct, int(pct))
        super().progress(self._pct, task)


def combine_statuses(statuses: List[EngineStatus]) -> EngineStatus:
    """Outcome of an engine made of several phases: partial as soon as some worked and some did not."""
    total = EngineStatus()
    if not statuses:
        return total
    for st in statuses:
        for note in st.notes:
            total.degrade("ok", note)
        total.findings += st.findings
    if all(st.status == "ok" for st in statuses):
        total.status = "ok"
    elif any(st.status in ("ok", "partial") for st in statuses):
        total.status = "partial"
    else:
        total.status = "failed" if any(st.status == "failed" for st in statuses) else "skipped"
    return total


class _Pipeline:
    def __init__(self, run: _LocalRun) -> None:
        self.run = run
        self.scan = run.scan
        self.config: Dict[str, Any] = self.scan.get("config") or {}
        self.engines: List[str] = list(dict.fromkeys(self.scan.get("engines") or ["native"]))
        self.settings = get_settings()
        self.targets: str = self.scan["targets"]
        self.parsed, _rejected = parse_targets(self.targets)
        self.target_names = {t.host for t in self.parsed if t.kind == "host"}

        self.findings: List[Dict[str, Any]] = []
        self.hosts: Dict[str, Dict[str, Any]] = {}
        self.aliases: Dict[str, str] = {}   # IP -> name the user knows the asset by
        self.names: Dict[str, str] = {}     # any known name -> key in self.hosts
        self.engine_status: Dict[str, EngineStatus] = {}
        self.module_status: Dict[str, EngineStatus] = {}
        self.recon: Dict[str, Any] = {}
        self.internal_ad: Optional[Dict[str, Any]] = None
        self.proxy_url: Optional[str] = None
        self.routing: Dict[str, Any] = {"mode": "direct", "onion_mode": False, "exit_ip": "", "is_tor": False}
        self.nat: Dict[str, Any] = {}
        self.wan_info: Dict[str, Any] = {"ok": False, "ports": []}
        self.live_urls: List[str] = []
        self.cascaded_urls: List[str] = []

    # ------------------------------------------------------------------ results

    def add_host(self, host: Dict[str, Any], key: str = "") -> None:
        """One entry per asset, whatever engine saw it and under whatever name."""
        ip = str(host.get("ip") or "").lower()
        name = str(host.get("hostname") or ip).lower()
        if not key:
            if name in self.target_names and name != ip:
                self.aliases.setdefault(ip, name)
            key = self.names.get(name) or self.aliases.get(ip) or self.names.get(ip) or ip
        if not key:
            return
        for known in (name, key):
            self.names.setdefault(known, key)
        cur = self.hosts.get(key)
        if cur is None:
            self.names.setdefault(ip, key)
            self.hosts[key] = {**host, "ports": [dict(p) for p in host.get("ports") or []]}
            return
        if cur.get("ip") in ("", key) and ip and ip != key:
            cur["ip"] = ip
        if cur.get("os") in (None, "", UNKNOWN_OS) and host.get("os"):
            cur["os"] = host["os"]
        ports = {(p.get("port"), p.get("protocol", "tcp")): p for p in cur["ports"]}
        for new in host.get("ports") or []:
            old = ports.setdefault((new.get("port"), new.get("protocol", "tcp")), dict(new))
            for field, value in new.items():
                if value and not old.get(field):
                    old[field] = value
        cur["ports"] = sorted(ports.values(), key=lambda p: int(p.get("port") or 0))

    def results(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
        """(findings, hosts, summary) for what has been collected so far."""
        unique = consolidate_findings(self.findings, aliases=self.aliases)
        hosts = {k: {**h, "ports": list(h.get("ports") or [])} for k, h in self.hosts.items()}
        for f in unique:
            f_host = str(f.get("host") or "").lower()
            if not f_host:
                continue
            key = self.names.get(f_host, f_host)
            entry = hosts.setdefault(key, {"ip": f_host, "hostname": f_host, "os": "Web / Application Server", "ports": []})
            port = int(f.get("port") or 0)
            if port > 0 and all(int(p.get("port") or 0) != port for p in entry["ports"]):
                entry["ports"].append({
                    "port": port, "protocol": f.get("protocol") or "tcp", "state": "open",
                    "service": f.get("service") or "", "version": "",
                })
        host_list = list(hosts.values())

        nat_stats: Dict[str, Any] = {}
        if not self.proxy_url and self.nat.get("has_nat_loopback") and self.nat.get("egress_public_ip"):
            host_list, unique, nat_stats = filter_loopback_artifacts(
                self.nat.get("details", []), host_list, unique, self.wan_info, self.nat["egress_public_ip"],
                locale=self.settings.get("locale", "en"),
            )
        summary = {
            "total_hosts": len(host_list),
            "up_hosts": len(host_list),
            "total_ports": sum(len(h.get("ports") or []) for h in host_list),
            "engines_used": self.engines,
            "nat_loopback_detected": bool(nat_stats),
            "nat_guard": nat_stats,
            "routing": self.routing,
            "module_status": {name: st.as_dict() for name, st in self.module_status.items()},
            **({"recon": self.recon} if self.recon else {}),
            **({"internal_ad": self.internal_ad} if self.internal_ad else {}),
        }
        return unique, host_list, summary

    def _fill_missing(self) -> Dict[str, EngineStatus]:
        missing = {e: EngineStatus("skipped", "non eseguito", 0, ["non eseguito"]) for e in self.engines if e not in self.engine_status}
        return {**self.engine_status, **missing}

    def checkpoint(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
        """Save everything collected so far: a crash, a stop or a restart later cannot lose it."""
        findings, hosts, summary = self.results()
        counts = severity_counts(findings)
        full = {
            **summary, **counts, "total_findings": len(findings), **compute_risk(counts),
            "engine_status": {name: st.as_dict() for name, st in self._fill_missing().items()},
            "incomplete": True,  # until finish() says otherwise
        }
        conn, scan_id = self.run.conn, self.run.scan_id
        with conn:
            if conn.execute("SELECT 1 FROM scans WHERE id = ?;", (scan_id,)).fetchone() is None:
                raise ScanStopped()  # deleted meanwhile
            # Someone may already be triaging the results of a scan still running
            triaged = conn.execute(
                "SELECT fingerprint, status FROM findings WHERE scan_id = ? AND status != 'open';", (scan_id,),
            ).fetchall()
            conn.execute("DELETE FROM findings WHERE scan_id = ?;", (scan_id,))
            insert_findings(conn, scan_id, self.scan["org_id"], findings)
            for row in triaged:
                conn.execute(
                    "UPDATE findings SET status = ? WHERE scan_id = ? AND fingerprint = ?;",
                    (row["status"], scan_id, row["fingerprint"]),
                )
            conn.execute(
                "UPDATE scans SET hosts_json = ?, summary_json = ? WHERE id = ?;",
                (json.dumps(hosts), json.dumps(full), scan_id),
            )
        return findings, hosts, summary

    # ------------------------------------------------------------------ engines

    async def _interruptible(self, coro: Awaitable[Any]) -> Any:
        """Await an engine; after a stop give it a moment to return partial results, then cancel it."""
        task = asyncio.ensure_future(coro)
        cancel_at: Optional[float] = None
        try:
            while not task.done():
                await asyncio.wait({task}, timeout=0.5)
                if not task.done() and self.run.stopped():
                    cancel_at = cancel_at or time.monotonic() + _STOP_GRACE_SEC
                    if time.monotonic() >= cancel_at:
                        break
        finally:
            if not task.done():
                task.cancel()
                await asyncio.wait({task}, timeout=5)
        if not task.done() or task.cancelled():
            raise ScanStopped()
        return task.result()

    async def engine(
        self, name: str, fn: Callable[..., Awaitable[Any]], pct: int, task: str,
        status: Optional[EngineStatus] = None, **kwargs: Any,
    ) -> Tuple[Any, EngineStatus]:
        """Run one engine in isolation. Returns (its result or None, what happened)."""
        self.run.check_stop()
        self.run.progress(pct, task)
        status = status if status is not None else EngineStatus()
        accepted = inspect.signature(fn).parameters
        for key, value in (("status", status), ("should_stop", self.run.stopped)):
            if key in accepted:
                kwargs[key] = value
        try:
            return await self._interruptible(fn(**kwargs)), status
        except ScanStopped:
            status.degrade("partial", "interrotto dall'utente")
            raise
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"[:300] if not isinstance(exc, (RuntimeError, ValueError)) else str(exc)[:300]
            self.run.log("ERROR", f"[{name}] {reason}")
            status.degrade("failed", reason)
            return None, status

    def collect(self, status: EngineStatus, findings: Any, hosts: Any = None) -> None:
        for h in hosts or []:
            self.add_host(h)
        new = [f for f in findings or [] if isinstance(f, dict)]
        self.findings.extend(new)
        status.findings = len(new)
        self.checkpoint()

    def skip(self, name: str, reason: str) -> None:
        self.run.log("WARN", f"[{name}] Saltato: {reason}")
        self.engine_status[name] = EngineStatus("skipped", reason, 0, [reason])

    # ------------------------------------------------------------------ phases

    async def setup_routing(self) -> None:
        """Decide how packets leave. Any doubt stops the scan: the user asked not to show their address."""
        log = self.run.log
        if bool(self.config.get("onion_mode")):
            self.run.progress(8, "Avvio circuito Tor (Onion Routing)...")
            log("INFO", "[Onion Routing] Inizializzazione demone Tor e negoziazione circuito anonimo...")
            tor_res = await self._interruptible(ensure_tor_running(timeout=90.0, log_callback=log))
            if not tor_res.get("ok"):
                raise RuntimeError(
                    f"Modalità Onion attivata ma Tor non è disponibile: {tor_res.get('error', 'avvio fallito')}. "
                    "Scansione bloccata per prevenire IP leak."
                )
            control_port = int(tor_res.get("control_port") or 19051)
            await rotate_tor_circuit(control_port)
            exit_info = await self._interruptible(confirm_tor_exit(tor_res["proxy_url"], control_port))
            if not (exit_info.get("ok") and exit_info.get("is_tor")):
                raise RuntimeError(
                    f"Uscita tramite Tor non confermata ({exit_info.get('error') or 'verifica non riuscita'}). "
                    "Scansione bloccata per prevenire IP leak."
                )
            self.proxy_url = tor_res["proxy_url"]
            self.routing = {
                "mode": "tor", "onion_mode": True, "proxy_url": self.proxy_url,
                "exit_ip": exit_info.get("ip", ""), "is_tor": True,
            }
            log("INFO", f"[Onion Routing] Circuito Tor operativo — Exit IP visibile: {exit_info.get('ip')}")
            return

        raw_proxy = open_value(self.config.get("proxy_url"))
        if self.config.get("proxy_url") and not raw_proxy:
            raise RuntimeError("Proxy salvato non leggibile (chiave di cifratura cambiata?). Scansione bloccata per prevenire IP leak.")
        if not raw_proxy:
            return
        proxy_url = validate_proxy_url(raw_proxy)
        if not proxy_url:
            raise RuntimeError("Proxy non valido. Scansione bloccata per prevenire IP leak.")
        self.run.progress(8, "Verifica connettività proxy SOCKS5/HTTP...")
        exit_info = await self._interruptible(get_proxy_exit_ip(proxy_url, timeout=15.0))
        sanitized = proxy_url.split("@")[-1]
        if not exit_info.get("ok"):
            raise RuntimeError(
                f"Proxy configurato non raggiungibile ({sanitized}): {exit_info.get('error', 'errore connessione')}. "
                "Scansione bloccata per prevenire IP leak."
            )
        self.proxy_url = proxy_url
        self.routing = {
            "mode": "custom_proxy", "onion_mode": False, "proxy_url": sanitized,
            "exit_ip": exit_info.get("ip", ""), "is_tor": bool(exit_info.get("is_tor", False)),
        }
        log("INFO", f"[Proxy Routing] Instradamento tramite {sanitized} — Exit IP: {exit_info.get('ip')}")

    async def check_nat(self) -> None:
        if self.proxy_url:
            self.run.log("INFO", "NAT Loopback Guard disabilitato in modalità Onion/Proxy (traffico instradato verso nodo di uscita esterno).")
            return
        try:
            self.nat = await asyncio.to_thread(check_targets_nat_loopback, [t.raw for t in self.parsed if not t.is_group])
            egress_ip = self.nat.get("egress_public_ip")
            if self.nat.get("has_nat_loopback") and egress_ip:
                self.run.log(
                    "WARN",
                    f"NAT Loopback Guard: target {', '.join(self.nat.get('loopback_targets', []))} corrisponde all'IP pubblico di uscita ({egress_ip}). Verifica WAN esterna in corso.",
                )
                self.wan_info = await asyncio.to_thread(query_external_wan_internetdb, egress_ip)
        except Exception as exc:
            self.run.log("WARN", f"NAT Guard pre-check non riuscito: {type(exc).__name__}")

    async def subdomains(self) -> None:
        if not self.config.get("enable_subdomain_enum"):
            return
        status = self.engine_status["subdomain_enum"] = EngineStatus()
        result, _ = await self.engine(
            "SubRaptor", run_subraptor_pipeline, 12, "SubRaptor Discovery, DNS Zone & Subdomain Takeover...", status,
            targets=self.targets,
            wordlist_id=self.config.get("subdomain_wordlist", "passive_only"),
            checks=self.config.get("subdomain_checks"),
            proxy_url=self.proxy_url,
            onion_mode=bool(self.config.get("onion_mode")),
            log_callback=self.run.log,
        )
        if not result:
            return
        recon_data, findings = result
        self.recon.update(recon_data)
        for row in recon_data.get("live_subdomains", []):
            sub_host, url = str(row.get("subdomain") or "").lower(), row.get("url") or ""
            if url and not row.get("redirected_offsite"):  # it only sends visitors to a site out of scope
                self.cascaded_urls.append(url)
            if sub_host and sub_host not in self.names:
                live = parse_targets([url])[0] if url else []
                port = (live[0].port if live else None) or (443 if url.startswith("https://") else 80)
                self.add_host({
                    "ip": row.get("ip") or sub_host,
                    "hostname": sub_host,
                    "os": f"HTTP/{row.get('status_code', 200)} {(row.get('webserver') or '').strip()}".strip(),
                    "ports": [{
                        "port": port, "protocol": "tcp", "state": "open",
                        "service": "https" if url.startswith("https://") else "http", "version": row.get("webserver", ""),
                    }],
                }, key=sub_host)
        if self.config.get("cascade_subdomains", True) and self.cascaded_urls:
            limit = max(1, min(int(self.config.get("cascade_limit") or 20), 50))
            self.cascaded_urls = list(dict.fromkeys(self.cascaded_urls))[:limit]
            self.run.log("INFO", f"[Orchestrator] Passaggio di {len(self.cascaded_urls)} sottodomini HTTP/S vivi ai motori Web.")
        else:
            self.cascaded_urls = []
        self.collect(status, findings)

    async def nmap(self) -> bool:
        """True when the port scan can be relied upon."""
        if "nmap" not in self.engines:
            return False
        if self.proxy_url:
            self.skip("nmap", "non può passare da un proxy senza esporre l'IP reale; porte verificate dal motore nativo")
            return False
        if not detect_nmap()["installed"]:
            self.skip("nmap", "Nmap non installato")
            return False
        nse = self.config.get("nse_scripts") or {
            "full_purple": ["default", "safe"],
            "nse_vuln_sweep": ["vuln"],
            "web_ssl_audit": ["http-security-headers", "ssl-cert", "ssl-enum-ciphers"],
        }.get(self.scan.get("scan_profile") or "", [])
        status = self.engine_status["nmap"] = EngineStatus()
        result, _ = await self.engine(
            "Nmap", run_nmap_scan, 20, "Esecuzione Nmap Host Discovery, Service & NSE Scan...", status,
            targets=self.targets,
            ports=self.config.get("ports"),
            nmap_flags=self.config.get("nmap_flags") or self.config.get("nmap_args"),
            nse_scripts=nse,
            log_callback=self.run.log,
        )
        if result:
            self.collect(status, result["findings"], result["hosts"])
        return status.status == "ok"

    def _native_ports(self, nmap_ok: bool) -> List[int]:
        spec = self.config.get("ports")
        name = str(spec).strip().lower() if isinstance(spec, str) else ""
        if not spec or name in ("top-100", "top-1000", "default"):
            ports = list(COMMON_PORTS)
        elif name in ("all", "full", "1-65535", "0-65535"):
            ports = list(COMMON_PORTS) if nmap_ok else list(range(1, 65536))
        else:
            ports = parse_ports(spec)
        # Open ports Nmap found get the service checks only the native engine has
        known = {int(p["port"]) for h in self.hosts.values() for p in h["ports"] if p.get("protocol", "tcp") == "tcp" and p.get("port")}
        return sorted(set(ports) | known)

    async def native_net(self, nmap_ok: bool) -> Optional[EngineStatus]:
        fallback = bool(self.proxy_url) and "nmap" in self.engines
        if not ({"native", "native_net"} & set(self.engines) or fallback):
            return None
        targets: List[str] = [t.raw for t in self.parsed]
        if nmap_ok and len(self.hosts) > 3:
            # Large network already mapped by Nmap: go back only where something answers
            targets = [k for k, h in self.hosts.items() if h["ports"]] or list(self.hosts)
        status = EngineStatus()
        try:
            ports = self._native_ports(nmap_ok)
        except ValueError as exc:
            status.degrade("failed", str(exc))
            return status
        result, _ = await self.engine(
            "Native Net", run_native_net_scan, 42, "Scansione TCP & Banner Grabbing nativo in corso...", status,
            targets=targets, ports=ports, log_callback=self.run.log, proxy_url=self.proxy_url,
        )
        if result:
            self.collect(status, result[1], result[0])
        if fallback and "native_net" not in self.engines:
            self.engine_status["native_net"] = status
        return status

    def _wants(self, *names: str) -> bool:
        return any(n in self.engines or (n in _NATIVE_PHASES and "native" in self.engines) for n in names)

    async def find_web(self) -> None:
        """Find out which ports speak HTTP, instead of assuming it from the port number."""
        if not (self._wants("native_web", "nuclei", "zap") or self.config.get("enable_dir_enum")
                or (self.config.get("enable_tech_fingerprint", True) and (self.target_names or any(t.scheme for t in self.parsed)))):
            return
        self.run.check_stop()
        self.run.progress(52, "Individuazione dei servizi Web...")
        try:
            urls, omitted = await self._interruptible(discover_web_urls(
                self.targets, list(self.hosts.values()), proxy_url=self.proxy_url,
                should_stop=self.run.stopped, log_callback=self.run.log,
            ))
            self.live_urls = urls
            if omitted:
                self.run.log("WARN", f"[Web Discovery] {omitted} servizi Web oltre il limite non saranno analizzati.")
                self.module_status["web_discovery"] = EngineStatus("partial", f"{omitted} servizi Web non analizzati")
        except ScanStopped:
            raise
        except Exception as exc:
            self.run.log("ERROR", f"[Web Discovery] {type(exc).__name__}: {str(exc)[:200]}")
            self.live_urls = [t.raw if t.scheme else t.url("https" if t.port in (443, 8443) else "http") for t in self.parsed if not t.is_group]
        self.live_urls = list(dict.fromkeys(self.live_urls + self.cascaded_urls))

    def _no_web(self, net_ok: bool) -> EngineStatus:
        reason = "nessun servizio Web rilevato"
        return EngineStatus("ok", reason, 0, [reason]) if net_ok else EngineStatus("skipped", f"{reason} (porte non verificate)", 0, [reason])

    async def native_ssl(self) -> Optional[EngineStatus]:
        checks = self.config.get("web_checks")
        # The TLS check can also be asked for as one of the Web checks
        if not self._wants("native_ssl") and not ("native_web" in self.engines and isinstance(checks, list) and "ssl" in checks):
            return None
        if isinstance(checks, list) and checks and "ssl" not in checks and "native_ssl" not in self.engines:
            return None  # the user picked the checks and left this one out
        targets: List[str] = [t.raw for t in self.parsed if not t.is_group] + self.cascaded_urls
        result, status = await self.engine(
            "Native SSL", run_native_ssl_scan, 56, "Audit Crittografia SSL/TLS in corso...",
            targets=targets, discovered_hosts=list(self.hosts.values()), log_callback=self.run.log, proxy_url=self.proxy_url,
        )
        self.collect(status, result)
        return status

    async def native_web(self, net_ok: bool) -> Optional[EngineStatus]:
        if not self._wants("native_web"):
            return None
        if not self.live_urls:
            return self._no_web(net_ok)
        result, status = await self.engine(
            "Native Web", run_native_web_scan, 62, "Audit Applicativo Web OWASP in corso...",
            targets=self.live_urls, web_checks=self.config.get("web_checks"),
            log_callback=self.run.log, proxy_url=self.proxy_url,
        )
        self.collect(status, result)
        return status

    async def web_tools(self, net_ok: bool) -> None:
        tools: List[Tuple[str, Callable[..., Awaitable[Any]], int, str, Dict[str, Any]]] = [
            ("nuclei", run_nuclei_scan, 70, "Esecuzione Nuclei Template & CVE Scan...",
             {"tags": self.config.get("nuclei_tags"), "severities": self.config.get("nuclei_severities")}),
            ("zap", run_zap_scan, 78, "Esecuzione OWASP ZAP Web Application Scan...",
             {"zap_mode": self.config.get("zap_mode") or "baseline"}),
        ]
        for name, fn, pct, task, extra in tools:
            if name not in self.engines:
                continue
            if not self.live_urls:
                self.engine_status[name] = self._no_web(net_ok)
                self.run.log("INFO", f"[{name}] Nessun servizio Web da analizzare.")
                continue
            status = self.engine_status[name] = EngineStatus()
            result, _ = await self.engine(
                name, fn, pct, task, status,
                targets=self.live_urls, log_callback=self.run.log, proxy_url=self.proxy_url, **extra,
            )
            self.collect(status, result)

    async def directories(self, net_ok: bool) -> None:
        if not self.config.get("enable_dir_enum"):
            return
        if not self.live_urls:
            self.engine_status["dir_enum"] = self._no_web(net_ok)
            return
        status = self.engine_status["dir_enum"] = EngineStatus()
        result, _ = await self.engine(
            "Feroxbuster", run_feroxbuster_scan, 84, "Enumerazione directory Web con Feroxbuster...", status,
            urls=self.live_urls,
            wordlist_id=self.config.get("dir_wordlist", "dirbuster_medium"),
            extensions=self.config.get("dir_extensions"),
            recursion=bool(self.config.get("dir_recursion", False)),
            max_depth=int(self.config.get("dir_max_depth") or 2),
            rate_limit=int(self.config.get("dir_rate_limit") or 100),
            time_limit=int(self.config.get("dir_time_limit") or 180),
            proxy_url=self.proxy_url,
            log_callback=self.run.log,
        )
        if result:
            self.recon["directories"] = result[0]
            self.collect(status, result[1])

    async def enrichment(self) -> None:
        """Modules on by default. Reported in module_status: third-party services being down is not a failed scan."""
        # Under the name in scope: a PTR name comes from the target's DNS and may well point to someone else
        by_ip = {str(h.get("ip") or k): {**h, "hostname": k} for k, h in self.hosts.items()}
        if self.config.get("enable_tech_fingerprint", True):
            status = self.module_status["tech_fingerprint"] = EngineStatus()
            stack, _ = await self.engine(
                "Tech Stack", run_tech_fingerprint, 87, "Fingerprinting Stack Tecnologico (httpx/Wappalyzer & Nmap CPE)...", status,
                urls=self.live_urls, hosts_dict=by_ip, existing_live_rows=self.recon.get("live_subdomains"),
                proxy_url=self.proxy_url, log_callback=self.run.log,
            )
            if stack:
                self.recon["tech_stack"] = stack
        if self.config.get("enable_cve_intel", True) and self.recon.get("tech_stack"):
            status = self.module_status["cve_intel"] = EngineStatus()
            result, _ = await self.engine(
                "CVE Intel", run_cve_intel_correlation, 88, "Correlazione CVE recenti, CISA KEV, EPSS & PoC pubblici...", status,
                tech_stack=self.recon["tech_stack"], proxy_url=self.proxy_url, log_callback=self.run.log,
            )
            if result:
                if result[0]:
                    self.recon["cve_intel"] = result[0]
                self.collect(status, result[1])
        if self.config.get("enable_external_osint", True):
            status = self.module_status["external_osint"] = EngineStatus()
            result, _ = await self.engine(
                "External OSINT", run_external_osint, 89, "External OSINT Intelligence (Shodan InternetDB / RIPEstat / GreyNoise)...", status,
                targets=self.targets, hosts_dict=by_ip, proxy_url=self.proxy_url,
                onion_mode=bool(self.config.get("onion_mode")), log_callback=self.run.log,
            )
            if result:
                if result[0]:
                    self.recon["external_osint"] = result[0]
                self.collect(status, result[1])

    async def internal_modules(self) -> None:
        secrets = _pop_ephemeral_scan_secrets(self.run.scan_id)
        payload = self.config.get("internal_ad_config")
        if "internal_ad" not in self.engines and not isinstance(payload, dict):
            return
        if self.proxy_url:
            self.skip("internal_ad", "i moduli interni non possono usare il proxy della scansione")
            return
        payload = {**(payload if isinstance(payload, dict) else {}), **secrets}
        if not payload:
            payload = {"enable_netexec": True, "netexec_protocols": ["smb", "ldap"]}
        statuses: Dict[str, EngineStatus] = {}
        result, outer = await self.engine(
            "Internal & AD", execute_internal_ad_modules, 90, "Moduli interni e Active Directory...",
            scan_id=self.run.scan_id, targets=self.targets, payload=payload,
            append_log=self.run.log, update_progress=self.run.progress, base_progress=90, statuses=statuses,
        )
        parts = list(statuses.values()) + ([outer] if outer.status != "ok" else [])
        status = combine_statuses(parts) if parts else EngineStatus("skipped", "nessun modulo interno selezionato", 0, ["nessun modulo interno selezionato"])
        self.engine_status["internal_ad"] = status
        if result:
            found = list(result[0].pop("hosts_detail", {}).values())
            self.internal_ad = result[0] or None
            self.collect(status, result[1], found)

    async def execute(self) -> None:
        log = self.run.log
        log("INFO", f"Inizializzazione scansione UrielScan per target: {self.targets}")
        self.run.progress(5, "Inizializzazione motori...")
        if not self.parsed:
            raise RuntimeError("Nessun target valido.")
        for name in self.engines:
            if name not in _KNOWN_ENGINES:
                self.skip(name, "motore sconosciuto")
        await self.setup_routing()
        self.run.check_stop()
        await self.check_nat()
        await self.subdomains()

        nmap_ok = await self.nmap()
        phases: Dict[str, Optional[EngineStatus]] = {}

        def note_native() -> None:
            done = {name: st for name, st in phases.items() if st is not None}
            for name, st in done.items():
                if name in self.engines:
                    self.engine_status[name] = st
            if "native" in self.engines and done:
                self.engine_status["native"] = combine_statuses(list(done.values()))

        phases["native_net"] = await self.native_net(nmap_ok)
        note_native()
        net_ok = nmap_ok or bool(phases["native_net"] and phases["native_net"].status == "ok")
        await self.find_web()
        phases["native_ssl"] = await self.native_ssl()
        note_native()
        phases["native_web"] = await self.native_web(net_ok)
        note_native()

        await self.web_tools(net_ok)
        await self.directories(net_ok)
        await self.enrichment()
        await self.internal_modules()
        self.run.check_stop()

        self.run.progress(92, "Consolidamento vulnerabilità e calcolo Risk Posture...")
        findings, hosts, summary = self.checkpoint()
        nat_stats = summary["nat_guard"]
        if nat_stats:
            log("INFO", f"NAT Loopback Guard: {nat_stats.get('suppressed_findings', 0)} finding non visibili dall'esterno, elencati nel finding del Guard.")
        await self.run.finish(findings, hosts, summary, self._fill_missing(), "Scansione completata con successo")


async def run_scan_pipeline(scan_id: int) -> None:
    run = _LocalRun(scan_id)
    pipeline: Optional[_Pipeline] = None
    try:
        if not run.scan or run.scan.get("status") == "stopped":
            return
        pipeline = _Pipeline(run)
        await pipeline.execute()
    except (ScanStopped, asyncio.CancelledError):
        run.log("WARN", "Scansione interrotta dall'utente.")
        _save_partial(pipeline)
        with run.conn:
            run.conn.execute(
                "UPDATE scans SET status = 'stopped', current_task = 'Scansione interrotta.', completed_at = ? "
                "WHERE id = ? AND status IN ('running', 'queued');",
                (datetime.now(timezone.utc).isoformat(), scan_id),
            )
    except Exception as exc:
        # An expected refusal explains itself; anything else also needs its type to be understood
        reason = str(exc) if isinstance(exc, RuntimeError) else f"{type(exc).__name__}: {exc}"
        _save_partial(pipeline)
        run.fail(reason[:400])
    finally:
        run.close()


def _save_partial(pipeline: Optional[_Pipeline]) -> None:
    if pipeline is None:
        return
    try:
        pipeline.checkpoint()
    except Exception as exc:
        if not isinstance(exc, ScanStopped):
            print(f"[SCAN #{pipeline.run.scan_id}] partial results not saved: {type(exc).__name__}")
