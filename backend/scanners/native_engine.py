"""Built-in engine: TCP port scan, read-only service checks, TLS audit and web audit. Needs no external tool.

Every connection goes through _connect() or a client from _http_client(), so proxy mode has no way around the proxy.
"""

import asyncio
import hashlib
import html
import ipaddress
import json
import re
import secrets
import ssl
import struct
import time
import urllib.parse
import warnings
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Set, Tuple

import certifi
import httpx
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from backend.scanners.common import (
    EngineStatus, HttpResult, bounded_request, expand_group, parse_targets, safe_get, url_host,
)
from backend.scanners.nmap_engine import UNKNOWN_OS, open_port_finding, parse_ports
from backend.scanners.tor_engine import open_proxied_connection, to_httpx_proxy_url

PORT_SERVICE_MAP = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 81: "http-alt", 88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https", 445: "microsoft-ds",
    465: "smtps", 587: "submission", 636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s",
    1433: "ms-sql-s", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
    2379: "etcd", 3000: "http-dev", 3001: "http-dev", 3128: "http-proxy", 3306: "mysql",
    3389: "ms-wbt-server", 4443: "https-alt", 5000: "http-api", 5001: "http-api", 5040: "windows-rpc",
    5357: "ws-discovery", 5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5901: "vnc",
    5984: "couchdb", 5985: "winrm-http", 5986: "winrm-https", 6379: "redis", 6443: "kubernetes",
    7001: "http-weblogic", 7070: "http-alt", 7680: "p2p-wudf", 8000: "http-alt", 8008: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8088: "http-alt", 8090: "http-alt", 8161: "http-activemq",
    8181: "http-alt", 8200: "http-vault", 8443: "https-alt", 8500: "http-consul", 8834: "https-nessus",
    8883: "mqtt-tls", 8888: "http-alt", 9000: "http-service", 9001: "http-service", 9042: "cassandra",
    9090: "http-prometheus", 9092: "kafka", 9200: "elasticsearch", 9443: "https-alt", 10000: "http-webmin",
    10250: "kubelet", 10255: "kubelet-readonly", 11211: "memcached", 15672: "http-rabbitmq", 27017: "mongodb",
}
COMMON_PORTS = sorted(PORT_SERVICE_MAP)

# Raw printing: whatever is sent to these ports ends up on paper
_PRINTER_PORTS = set(range(9100, 9108))
_NOT_WEB_PORTS = _PRINTER_PORTS | {
    21, 22, 23, 25, 53, 88, 110, 111, 135, 139, 143, 389, 445, 465, 587, 636, 873, 993, 995, 1433, 1521, 1883,
    2049, 3306, 3389, 5040, 5432, 5672, 5900, 5901, 6379, 8883, 9042, 9092, 11211, 27017, 27018,
}
_STARTTLS_PORTS = {21: "ftp", 25: "smtp", 110: "pop3", 143: "imap", 587: "smtp"}
_NOT_TLS_PORTS = _PRINTER_PORTS | {
    22, 23, 53, 80, 88, 111, 135, 139, 389, 445, 873, 1433, 1521, 1883, 2049, 3306, 3389, 5040, 5432, 5900, 5901,
    6379, 11211, 27017, 27018,
}
_SERVER_SPEAKS_FIRST = {21, 22, 23, 25, 110, 143, 587, 3306, 5900, 5901}
_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) UrielScan/1.1"
_MAX_GROUP_DIRECT = 1024
_MAX_GROUP_PROXIED = 64

StopCheck = Optional[Callable[[], bool]]
LogFn = Callable[[str, str], None]


def _logger(callback: Optional[Callable[[str, str], Any]]) -> LogFn:
    def log(level: str, msg: str) -> None:
        if callback:
            try:
                callback(level, msg)
            except Exception:
                pass
    return log


def _finding(engine: str, host: str, port: int, service: str, title: str, severity: str, cvss: float, **extra: Any) -> Dict[str, Any]:
    return {
        "host": host, "port": port, "protocol": "tcp", "service": service, "title": title,
        "severity": severity, "cvss": cvss, "cve_ids": "", "cwe_id": "", "source_engine": engine,
        "description": "", "evidence": "", "remediation": "",
        "mitre_tactic": "Discovery", "mitre_technique": "T1046 - Network Service Discovery", "ai_insight": "",
        **extra,
    }


# ==========================================
# 1. NETWORK SCAN MODULE
# ==========================================

async def _connect(host: str, port: int, timeout: float, proxy_url: Optional[str]) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if proxy_url:
        return await open_proxied_connection(host, port, proxy_url, timeout=max(timeout, 8.0))
    return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)


async def _close(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
    except Exception:
        pass


async def probe_port(
    ip: str,
    port: int,
    timeout: float = 1.5,
    proxy_url: Optional[str] = None,
) -> Tuple[bool, str]:
    """(open, banner)"""
    state, banner = await _probe(ip, port, timeout, proxy_url)
    return state == "open", banner


async def _probe(ip: str, port: int, timeout: float, proxy_url: Optional[str], grab: bool = True) -> Tuple[str, str]:
    """State is open, refused (a host is there, port closed) or silent."""
    try:
        reader, writer = await _connect(ip, port, timeout, proxy_url)
    except ConnectionRefusedError:
        return "refused", ""
    except Exception:
        return "silent", ""
    banner = ""
    try:
        if grab and port not in _PRINTER_PORTS:
            if port not in _SERVER_SPEAKS_FIRST:
                writer.write(b"HEAD / HTTP/1.0\r\n\r\n" if port in (80, 8000, 8080) else b"\r\n")
                await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), timeout=2.5 if proxy_url else 1.2)
            banner = re.sub(r"[^\x20-\x7e\r\n\t]", ".", data.decode("latin-1")).strip()
    except Exception:
        pass
    finally:
        await _close(writer)
    return "open", banner


async def _live_group_hosts(addresses: List[str], proxy_url: Optional[str], should_stop: StopCheck) -> List[str]:
    """Hosts of a network that answer on a common port, a refusal included."""
    ports = (443, 80, 22) if proxy_url else (443, 80, 445, 22, 135, 3389, 8080, 53)
    sem = asyncio.Semaphore(12 if proxy_url else 256)
    live: Set[str] = set()

    async def check(address: str) -> None:
        async with sem:
            for port in ports:
                if should_stop and should_stop():
                    return
                state, _ = await _probe(address, port, 1.0, proxy_url, grab=False)
                if state != "silent":
                    live.add(address)
                    return

    await asyncio.gather(*(check(a) for a in addresses))
    return [a for a in addresses if a in live]


async def run_native_net_scan(
    targets: Any,
    ports: Optional[Any] = None,
    log_callback: Optional[Callable[[str, str], Any]] = None,
    proxy_url: Optional[str] = None,
    should_stop: StopCheck = None,
    status: Optional[EngineStatus] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """TCP connect scan with banners, plus a read-only check of services that must not be open to anyone."""
    status = status if status is not None else EngineStatus()
    log = _logger(log_callback)
    ports_to_scan = parse_ports(ports) if ports else list(COMMON_PORTS)

    parsed, rejected = parse_targets(targets)
    if rejected:
        status.degrade("partial", f"{len(rejected)} target non validi")
    wanted: Dict[str, Set[int]] = {}
    for t in parsed:
        if not t.is_group:
            wanted.setdefault(t.host, set()).update([t.port] if t.port else [])
            continue
        cap = _MAX_GROUP_PROXIED if proxy_url else _MAX_GROUP_DIRECT
        addresses, omitted = expand_group(t, cap)
        if omitted:
            log("WARN", f"[Native Net] {t.raw}: analizzati i primi {len(addresses)} indirizzi, {omitted} esclusi.")
            status.degrade("partial", f"{t.raw}: {omitted} indirizzi non analizzati")
        log("INFO", f"[Native Net] Ricerca host attivi su {t.raw} ({len(addresses)} IP)...")
        live = await _live_group_hosts(addresses, proxy_url, should_stop)
        log("INFO", f"[Native Net] Host attivi trovati su {t.raw}: {len(live)}")
        for address in live:
            wanted.setdefault(address, set())

    hosts: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    unresolved = 0
    for host, extra in wanted.items():
        if should_stop and should_stop():
            status.degrade("partial", "interrotto dall'utente")
            break
        ip_addr = host
        if not proxy_url:  # through a proxy the name is resolved at the far end: no local DNS query
            try:
                info = await asyncio.get_running_loop().getaddrinfo(host, None)
                # IPv4 first: many scanner machines have no working IPv6 route
                ip_addr = sorted(info, key=lambda i: ":" in i[4][0])[0][4][0]
            except (OSError, UnicodeError) as exc:
                log("WARN", f"[Native Net] Impossibile risolvere host {host}: {exc}")
                unresolved += 1
                continue

        todo = sorted(set(ports_to_scan) | extra)
        log("INFO", f"[Native Net] Scansione di {len(todo)} porte TCP su {host}" + (f" ({ip_addr})..." if ip_addr != host else "..."))
        width = 12 if proxy_url else (250 if len(todo) > 2000 else 100)
        timeout = 8.0 if proxy_url else 1.5
        deadline = time.monotonic() + 60 + len(todo) * timeout * 1.5 / width
        queue = iter(todo)
        open_ports: List[Dict[str, Any]] = []
        progress = {"answers": 0, "done": 0}

        async def worker() -> None:
            for port in queue:
                if time.monotonic() > deadline or (should_stop and should_stop()):
                    return
                state, banner = await _probe(ip_addr, port, timeout, proxy_url)
                progress["done"] += 1
                progress["answers"] += state != "silent"
                if state == "open":
                    service = PORT_SERVICE_MAP.get(port, "unknown")
                    open_ports.append({
                        "port": port, "protocol": "tcp", "service": service,
                        "product": banner.splitlines()[0][:60] if banner else service,
                        "version": "", "state": "open", "banner": banner,
                    })

        await asyncio.gather(*(worker() for _ in range(min(width, len(todo)))))
        if progress["done"] < len(todo):
            stopped = bool(should_stop and should_stop())
            status.degrade("partial", "interrotto dall'utente" if stopped else f"{host}: {len(todo) - progress['done']} porte non verificate (tempo esaurito)")

        open_ports.sort(key=lambda p: p["port"])
        for p in open_ports:
            findings.append(open_port_finding(host, p["port"], "tcp", p["service"], p["banner"][:300], "native_net"))
        findings.extend(await _check_services(host, ip_addr, [p["port"] for p in open_ports], proxy_url, should_stop))

        if progress["answers"] or not _is_ip(host):
            hosts.append({"ip": ip_addr, "hostname": host, "os": UNKNOWN_OS, "ports": open_ports, "alive": bool(progress["answers"])})
        else:
            log("WARN", f"[Native Net] {host}: nessuna risposta (host spento o filtrato).")
        log("INFO", f"[Native Net] Scansione {host} completata: {len(open_ports)} porte aperte rilevate.")

    if unresolved:
        status.degrade("partial" if hosts else "failed", f"{unresolved} nomi non risolti")
    status.findings = len(findings)
    return hosts, findings


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ------------------------------------------------------------------
# Services that answer without asking who is there. Only read commands: nothing is created, changed or deleted.
# ------------------------------------------------------------------

class _Service:
    """Where to connect, for one check."""

    def __init__(self, host: str, ip: str, port: int, proxy_url: Optional[str]) -> None:
        self.host, self.ip, self.port, self.proxy_url = host, ip, port, proxy_url

    async def exchange(self, *messages: bytes, greeting: bool = False) -> List[bytes]:
        """Send messages one at a time and return the replies (greeting first, when the server speaks first)."""
        reader, writer = await _connect(self.ip, self.port, 4.0, self.proxy_url)
        replies: List[bytes] = []
        wait = 10.0 if self.proxy_url else 3.0
        try:
            if greeting:
                replies.append(await asyncio.wait_for(reader.read(4096), wait))
            for message in messages:
                writer.write(message)
                await writer.drain()
                replies.append(await asyncio.wait_for(reader.read(65536), wait))
        except (asyncio.TimeoutError, OSError):
            pass
        finally:
            await _close(writer)
        return replies + [b""] * (len(messages) + greeting - len(replies))

    async def http(self, path: str, scheme: str = "http", method: str = "GET", **kwargs: Any) -> HttpResult:
        async with _http_client(self.proxy_url) as client:
            return await bounded_request(
                client, method, f"{scheme}://{url_host(self.host)}:{self.port}{path}",
                max_bytes=65536, total_timeout=20.0 if self.proxy_url else 6.0, **kwargs,
            )

    def report(self, title: str, severity: str, cvss: float, description: str, evidence: str, remediation: str) -> Dict[str, Any]:
        return _finding(
            "native_net", self.host, self.port, PORT_SERVICE_MAP.get(self.port, "unknown"), title, severity, cvss,
            cwe_id="CWE-306", signature=f"port:{self.port}/tcp", description=description,
            evidence=f"{self.host}:{self.port}\n{evidence}"[:2000], remediation=remediation,
            mitre_tactic="Initial Access", mitre_technique="T1190 - Exploit Public-Facing Application",
            ai_insight="Accesso senza credenziali verificato con una richiesta di sola lettura.",
        )


def _json(result: HttpResult) -> Any:
    try:
        return json.loads(result.text) if result.status == 200 else None
    except ValueError:
        return None


async def _check_redis(s: _Service) -> Optional[Dict[str, Any]]:
    pong, info = await s.exchange(b"PING\r\n", b"INFO server\r\n")
    if not pong.startswith(b"+PONG"):
        return None
    version = re.search(rb"redis_version:([\w.]+)", info)
    return s.report(
        "Database Redis Accessibile Senza Autenticazione", "critical", 9.8,
        "Redis risponde ai comandi senza chiedere credenziali: chiunque raggiunga la porta può leggere e modificare i dati e, spesso, eseguire codice sul server.",
        f"PING -> PONG\nVersione: {version.group(1).decode() if version else 'non dichiarata'}",
        "Impostare requirepass o le ACL, limitare il bind a 127.0.0.1 e filtrare la porta sul firewall.",
    )


async def _check_memcached(s: _Service) -> Optional[Dict[str, Any]]:
    (reply,) = await s.exchange(b"version\r\n")
    if not reply.startswith(b"VERSION "):
        return None
    return s.report(
        "Memcached Accessibile Senza Autenticazione", "high", 7.5,
        "La cache risponde a chiunque: i dati (spesso sessioni) sono leggibili e modificabili.",
        reply.decode("latin-1").strip()[:100], "Limitare l'ascolto a 127.0.0.1, disattivare UDP e filtrare la porta.",
    )


async def _check_mongodb(s: _Service) -> Optional[Dict[str, Any]]:
    doc = b"\x10listDatabases\x00" + struct.pack("<i", 1) + b"\x08nameOnly\x00\x01" + b"\x02$db\x00" + struct.pack("<i", 6) + b"admin\x00"
    bson = struct.pack("<i", len(doc) + 5) + doc + b"\x00"
    body = struct.pack("<I", 0) + b"\x00" + bson
    (reply,) = await s.exchange(struct.pack("<iiii", 16 + len(body), 1, 0, 2013) + body)
    if b"\x04databases\x00" not in reply:
        return None
    names = [n.decode("utf-8", "replace") for n in re.findall(rb"\x02name\x00....([^\x00]{1,64})\x00", reply, re.DOTALL)]
    return s.report(
        "Database MongoDB Accessibile Senza Autenticazione", "critical", 9.8,
        "MongoDB elenca i database senza chiedere credenziali: i dati sono leggibili e modificabili da chiunque.",
        f"listDatabases -> {', '.join(names[:20])}", "Abilitare security.authorization e limitare bindIp.",
    )


async def _check_elasticsearch(s: _Service) -> Optional[Dict[str, Any]]:
    for scheme in ("http", "https"):
        try:
            data = _json(await s.http("/", scheme))
        except (httpx.HTTPError, asyncio.TimeoutError):
            continue
        if isinstance(data, dict) and "cluster_name" in data and "version" in data:
            return s.report(
                "Elasticsearch/OpenSearch Accessibile Senza Autenticazione", "critical", 9.1,
                "Il cluster risponde senza credenziali: gli indici sono leggibili e, di norma, modificabili.",
                f"Cluster: {str(data['cluster_name'])[:80]}\nVersione: {str((data.get('version') or {}).get('number', ''))[:20]}",
                "Attivare la sicurezza (xpack.security) e limitare l'accesso di rete.",
            )
    return None


async def _check_docker(s: _Service) -> Optional[Dict[str, Any]]:
    data = _json(await s.http("/version"))
    if not isinstance(data, dict) or "ApiVersion" not in data:
        return None
    return s.report(
        "API Docker Esposta Senza Autenticazione", "critical", 9.8,
        "Chi raggiunge l'API Docker può avviare container privilegiati e prendere il controllo dell'host come root.",
        f"GET /version -> Docker {str(data.get('Version', ''))[:30]} (API {str(data['ApiVersion'])[:10]})",
        "Rimuovere l'ascolto TCP o proteggerlo con TLS reciproco (porta 2376).",
    )


async def _check_kubelet(s: _Service) -> Optional[Dict[str, Any]]:
    data = _json(await s.http("/pods", "http" if s.port == 10255 else "https"))
    if not isinstance(data, dict) or data.get("kind") != "PodList":
        return None
    readonly = s.port == 10255
    return s.report(
        "Kubelet Accessibile in Forma Anonima", "high" if readonly else "critical", 7.5 if readonly else 9.8,
        "Il kubelet mostra i pod senza autenticazione" + ("." if readonly else " e può consentire l'esecuzione di comandi nei container."),
        f"GET /pods -> {len(data.get('items') or [])} pod", "Impostare --anonymous-auth=false e --read-only-port=0.",
    )


async def _check_kubernetes(s: _Service) -> Optional[Dict[str, Any]]:
    data = _json(await s.http("/api/v1/namespaces", "https"))
    if not isinstance(data, dict) or data.get("kind") != "NamespaceList":
        return None
    return s.report(
        "API Kubernetes Accessibile in Forma Anonima", "critical", 9.8,
        "L'utente anonimo può leggere le risorse del cluster.",
        f"GET /api/v1/namespaces -> {len(data.get('items') or [])} namespace", "Rimuovere i ruoli assegnati a system:anonymous e limitare l'accesso all'API server.",
    )


async def _check_etcd(s: _Service) -> Optional[Dict[str, Any]]:
    # Range is a read; keys_only and limit keep any secret out of the reply
    data = _json(await s.http("/v3/kv/range", method="POST", json={"key": "AA==", "range_end": "AA==", "limit": "1", "keys_only": True}))
    if not isinstance(data, dict) or "cluster_id" not in (data.get("header") or {}):
        return None
    return s.report(
        "etcd Accessibile Senza Autenticazione", "critical", 9.8,
        "etcd contiene lo stato del cluster, segreti di Kubernetes compresi, e risponde a chiunque.",
        "POST /v3/kv/range (sola lettura) accettata", "Richiedere certificati client (--client-cert-auth) e limitare l'accesso di rete.",
    )


async def _check_couchdb(s: _Service) -> Optional[Dict[str, Any]]:
    data = _json(await s.http("/_all_dbs"))
    if not isinstance(data, list) or not all(isinstance(n, str) for n in data):
        return None
    return s.report(
        "CouchDB Accessibile Senza Autenticazione", "high", 8.6, "L'elenco dei database è leggibile da chiunque.",
        f"GET /_all_dbs -> {', '.join(data[:20])}", "Creare un amministratore e impostare require_valid_user=true.",
    )


async def _check_consul(s: _Service) -> Optional[Dict[str, Any]]:
    data = _json(await s.http("/v1/agent/self"))
    if not isinstance(data, dict) or not isinstance(data.get("Config"), dict):
        return None
    return s.report(
        "API Consul Accessibile Senza Autenticazione", "high", 8.6, "L'agente Consul mostra la propria configurazione a chiunque.",
        f"Nodo: {str(data['Config'].get('NodeName', ''))[:80]}", "Abilitare le ACL con policy predefinita deny.",
    )


async def _check_jupyter(s: _Service) -> Optional[Dict[str, Any]]:
    data = _json(await s.http("/api/contents"))
    if not isinstance(data, dict) or data.get("type") != "directory" or "content" not in data:
        return None
    return s.report(
        "Jupyter Accessibile Senza Autenticazione", "critical", 9.8, "Chi apre il notebook può eseguire codice sul server.",
        "GET /api/contents -> elenco dei file", "Impostare token o password e non esporre il servizio.",
    )


async def _check_ftp(s: _Service) -> Optional[Dict[str, Any]]:
    _, user, login = await s.exchange(b"USER anonymous\r\n", b"PASS anonymous@example.com\r\n", greeting=True)
    if not (login.startswith(b"230") or user.startswith(b"230")):
        return None
    return s.report(
        "Accesso FTP Anonimo Consentito", "medium", 5.3, "Il server FTP accetta l'utente anonymous.",
        (login or user).decode("latin-1").strip()[:200], "Disabilitare l'accesso anonimo se non è voluto.",
    )


async def _check_vnc(s: _Service) -> Optional[Dict[str, Any]]:
    reader, writer = await _connect(s.ip, s.port, 4.0, s.proxy_url)
    try:
        version = await asyncio.wait_for(reader.readexactly(12), 5.0)
        if not version.startswith(b"RFB "):
            return None
        old = version[4:11] < b"003.007"
        writer.write(b"RFB 003.003\n" if old else b"RFB 003.008\n")
        await writer.drain()
        if old:
            no_auth = struct.unpack("!I", await asyncio.wait_for(reader.readexactly(4), 5.0))[0] == 1
        else:
            count = (await asyncio.wait_for(reader.readexactly(1), 5.0))[0]
            no_auth = 1 in await asyncio.wait_for(reader.readexactly(count), 5.0)
    finally:
        await _close(writer)
    if not no_auth:
        return None
    return s.report(
        "VNC Accessibile Senza Password", "critical", 9.8, "Il server VNC offre il tipo di sicurezza 'None': chiunque può controllare lo schermo.",
        f"{version.decode('latin-1').strip()}, security type 1 (None)", "Impostare una password e pubblicare VNC solo tramite VPN o SSH.",
    )


async def _check_mqtt(s: _Service) -> Optional[Dict[str, Any]]:
    client_id = f"uriel{secrets.token_hex(4)}".encode()
    body = b"\x00\x04MQTT\x04\x02\x00\x0a" + struct.pack("!H", len(client_id)) + client_id
    (reply,) = await s.exchange(bytes([0x10, len(body)]) + body)
    if reply[:4] != b"\x20\x02\x00\x00":
        return None
    return s.report(
        "Broker MQTT Senza Autenticazione", "high", 7.5, "Il broker accetta client anonimi: i messaggi dei dispositivi possono essere letti o falsificati.",
        "CONNECT senza credenziali -> CONNACK 0 (accettato)", "Impostare allow_anonymous false e usare TLS.",
    )


async def _check_rsync(s: _Service) -> Optional[Dict[str, Any]]:
    greeting, listing = await s.exchange(b"@RSYNCD: 31.0\n#list\n", greeting=True)
    modules = [ln.split(b"\t")[0].strip().decode("latin-1") for ln in listing.splitlines() if b"\t" in ln and not ln.startswith(b"@")]
    if not greeting.startswith(b"@RSYNCD") or not modules:
        return None
    return s.report(
        "Moduli rsync Elencabili Senza Autenticazione", "medium", 5.3, "Il demone rsync elenca i moduli condivisi a chiunque.",
        f"Moduli: {', '.join(modules[:20])}", "Impostare 'auth users', 'hosts allow' e 'list = no'.",
    )


_SERVICE_CHECKS: Dict[int, Callable[[_Service], Awaitable[Optional[Dict[str, Any]]]]] = {
    21: _check_ftp, 873: _check_rsync, 1883: _check_mqtt, 2375: _check_docker, 2379: _check_etcd,
    5900: _check_vnc, 5901: _check_vnc, 5984: _check_couchdb, 6379: _check_redis, 6443: _check_kubernetes,
    8500: _check_consul, 8888: _check_jupyter, 9200: _check_elasticsearch, 10250: _check_kubelet,
    10255: _check_kubelet, 11211: _check_memcached, 27017: _check_mongodb, 27018: _check_mongodb,
}


async def _check_services(host: str, ip: str, ports: Sequence[int], proxy_url: Optional[str], should_stop: StopCheck) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for port in ports:
        check = _SERVICE_CHECKS.get(port)
        if check is None or (should_stop and should_stop()):
            continue
        try:
            finding = await asyncio.wait_for(check(_Service(host, ip, port, proxy_url)), 30.0)
        except Exception:
            continue  # another protocol on that port: nothing to report
        if finding:
            out.append(finding)
    return out


# ==========================================
# 2. ENDPOINTS AND HTTP CLIENT
# ==========================================

def _tls_context(minimum: Optional[ssl.TLSVersion] = None, maximum: Optional[ssl.TLSVersion] = None, ciphers: str = "ALL") -> ssl.SSLContext:
    """Client context that accepts what browsers refuse: the point is to look at badly configured servers."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers(f"{ciphers}:@SECLEVEL=0")
    ctx.options |= 0x4  # SSL_OP_LEGACY_SERVER_CONNECT
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = minimum or ssl.TLSVersion.TLSv1
        if maximum:
            ctx.maximum_version = maximum
    return ctx


def _http_client(proxy_url: Optional[str]) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        proxy=to_httpx_proxy_url(proxy_url) if proxy_url else None,
        trust_env=False,  # an HTTP_PROXY variable of the server must not decide where scans go
        verify=_tls_context(),
        timeout=httpx.Timeout(18.0, connect=15.0) if proxy_url else httpx.Timeout(8.0, connect=5.0),
        headers={"User-Agent": _USER_AGENT},
    )


def _endpoints(targets: Any, hosts: Optional[List[Dict[str, Any]]]) -> Dict[Tuple[str, int], str]:
    """{(host, port): service}: open ports already found, else the usual web ports of each target."""
    parsed = [t for t in parse_targets(targets)[0] if not t.is_group]
    names = {t.host for t in parsed}
    found: Dict[Tuple[str, int], str] = {}
    seen: Set[str] = set()
    for t in parsed:
        if t.port or t.scheme:
            found[(t.host, t.port or (443 if t.scheme == "https" else 80))] = t.scheme or ""
    for h in hosts or []:
        ip, name = str(h.get("ip") or "").lower(), str(h.get("hostname") or "").lower()
        # The name chosen by the user is needed for SNI and virtual hosts; a PTR name is not
        label = name if name in names else (ip or name)
        seen.update({ip, label})
        for p in h.get("ports") or []:
            if p.get("protocol", "tcp") == "tcp" and p.get("state", "open") == "open" and p.get("port"):
                service = f"{p.get('service') or ''} {p.get('tunnel') or ''}".strip().lower()
                key = (label, int(p["port"]))
                found[key] = found.get(key) or service
    for t in parsed:
        if t.host not in seen and not t.port and not t.scheme:
            found.setdefault((t.host, 443), "https")
            found.setdefault((t.host, 80), "http")
    return found


async def discover_web_urls(
    targets: Any,
    hosts: Optional[List[Dict[str, Any]]] = None,
    proxy_url: Optional[str] = None,
    should_stop: StopCheck = None,
    log_callback: Optional[Callable[[str, str], Any]] = None,
    limit: int = 64,
) -> Tuple[List[str], int]:
    """URLs that really answer HTTP, on any open port. Returns (URLs, how many were left out by the limit)."""
    log = _logger(log_callback)
    explicit = [t for t in parse_targets(targets)[0] if t.scheme and not t.is_group]
    candidates = [
        (host, port, service) for (host, port), service in _endpoints(targets, hosts).items()
        if port not in _NOT_WEB_PORTS or "http" in service
    ]
    sem = asyncio.Semaphore(8 if proxy_url else 24)
    live: Dict[Tuple[str, int], Tuple[str, HttpResult]] = {}

    async with _http_client(proxy_url) as client:
        async def check(host: str, port: int, service: str) -> None:
            async with sem:
                schemes = ("http", "https") if port == 80 or service == "http" else ("https", "http")
                for scheme in schemes:
                    if should_stop and should_stop():
                        return
                    default = {"http": 80, "https": 443}[scheme]
                    base = f"{scheme}://{url_host(host)}{'' if port == default else f':{port}'}"
                    try:
                        res = await bounded_request(client, "GET", base + "/", max_bytes=8192, total_timeout=30.0 if proxy_url else 10.0)
                    except Exception:
                        continue
                    if scheme == "http" and res.status == 400 and "https" in res.text.lower():
                        continue  # "plain HTTP request was sent to HTTPS port"
                    live[(host, port)] = (base, res)
                    return

        await asyncio.gather(*(check(*c) for c in candidates))

    urls: List[str] = []
    covered: Set[str] = set()
    for t in explicit:
        port = t.port or (443 if t.scheme == "https" else 80)
        if (t.host, port) in live:
            urls.append(t.raw)
            covered.add(live[(t.host, port)][0])
        else:
            log("WARN", f"[Web Discovery] {t.raw} non risponde.")
    for host, port, _service in candidates:
        if (host, port) not in live:
            continue
        base, res = live[(host, port)]
        location = res.headers.get("location") or ""
        if base in covered:
            continue
        if base.startswith("http://") and res.status in (301, 302, 307, 308) and location.lower().startswith(f"https://{url_host(host)}") \
                and any(h == host and b.startswith("https://") for (h, _p), (b, _r) in live.items()):
            log("INFO", f"[Web Discovery] {base} rimanda a HTTPS: analizzata solo la versione HTTPS.")
            continue
        urls.append(base)
    urls = list(dict.fromkeys(urls))
    log("INFO", f"[Web Discovery] {len(urls)} servizi Web attivi" + (f": {', '.join(urls[:10])}" if urls else "."))
    return urls[:limit], max(0, len(urls) - limit)


# ==========================================
# 3. SSL/TLS INSPECTION MODULE
# ==========================================

async def _starttls(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, kind: str) -> None:
    async def reply() -> bytes:
        while True:  # multi-line SMTP/FTP replies: "250-..." continues, "250 ..." ends
            line = await asyncio.wait_for(reader.readline(), 8.0)
            if not line:
                raise ConnectionError("closed")
            if not re.match(rb"^\d{3}-", line) and not (kind == "imap" and line.startswith(b"* ") and expecting_tag):
                return line

    expecting_tag = False
    await reply()
    steps = {
        "smtp": [b"EHLO scanner.example.com\r\n", b"STARTTLS\r\n"], "ftp": [b"AUTH TLS\r\n"],
        "imap": [b"a1 STARTTLS\r\n"], "pop3": [b"STLS\r\n"],
    }[kind]
    answer = b""
    for step in steps:
        expecting_tag = True
        writer.write(step)
        await writer.drain()
        answer = await reply()
    if not re.match(rb"^(220|234|a1 OK|\+OK)", answer, re.IGNORECASE):
        raise ConnectionError("STARTTLS not offered")


async def _handshake(host: str, port: int, ctx: ssl.SSLContext, proxy_url: Optional[str]) -> ssl.SSLObject:
    """TLS handshake over memory buffers: works on every supported Python, through proxies and after STARTTLS."""
    async def run() -> ssl.SSLObject:
        reader, writer = await _connect(host, port, 5.0, proxy_url)
        try:
            if port in _STARTTLS_PORTS:
                await _starttls(reader, writer, _STARTTLS_PORTS[port])
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = ctx.wrap_bio(incoming, outgoing, server_hostname=None if _is_ip(host) else host)
            while True:
                try:
                    tls.do_handshake()
                    return tls
                except ssl.SSLWantReadError:
                    writer.write(outgoing.read())
                    await writer.drain()
                    data = await reader.read(16384)
                    if not data:
                        raise ConnectionError("closed during handshake")
                    incoming.write(data)
        finally:
            await _close(writer)

    return await asyncio.wait_for(run(), 40.0 if proxy_url else 12.0)


def _name_matches(host: str, pattern: str) -> bool:
    host, pattern = host.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        return "." in host and host.split(".", 1)[1] == pattern[2:]
    return host == pattern


def _certificate_findings(host: str, port: int, der: bytes, trust_error: str) -> List[Dict[str, Any]]:
    cert = x509.load_der_x509_certificate(der)
    now = datetime.now(timezone.utc)
    if hasattr(cert, "not_valid_after_utc"):
        starts, ends = cert.not_valid_before_utc, cert.not_valid_after_utc
    else:
        starts, ends = cert.not_valid_before.replace(tzinfo=timezone.utc), cert.not_valid_after.replace(tzinfo=timezone.utc)
    names: List[str] = []
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except (x509.ExtensionNotFound, ValueError):
        pass
    subject, issuer = cert.subject.rfc4514_string()[:200], cert.issuer.rfc4514_string()[:200]
    evidence = f"{host}:{port}\nSubject: {subject}\nIssuer: {issuer}\nValidità: {starts:%Y-%m-%d} / {ends:%Y-%m-%d}\nNomi: {', '.join(names[:10]) or '-'}"
    out: List[Dict[str, Any]] = []

    def add(title: str, severity: str, cvss: float, cwe: str, signature: str, description: str, remediation: str) -> None:
        out.append(_finding(
            "native_ssl", host, port, "tls", title, severity, cvss, cwe_id=cwe, signature=signature,
            description=description, evidence=evidence, remediation=remediation,
            mitre_tactic="Credential Access", mitre_technique="T1557 - Adversary-in-the-Middle",
        ))

    expired = ends < now
    if expired:
        add("Certificato TLS Scaduto", "medium", 6.5, "CWE-298", "cert_expired",
            f"Il certificato è scaduto il {ends:%Y-%m-%d}.", "Rinnovare il certificato e automatizzarne il rinnovo.")
    elif starts > now:
        add("Certificato TLS Non Ancora Valido", "medium", 5.3, "CWE-298", "cert_not_yet_valid",
            f"Il certificato vale dal {starts:%Y-%m-%d}.", "Verificare la data del server e il certificato installato.")
    elif ends - now < timedelta(days=21):
        add("Certificato TLS in Scadenza", "low", 3.1, "CWE-298", "cert_expiring",
            f"Il certificato scade il {ends:%Y-%m-%d}.", "Rinnovare il certificato e verificare il rinnovo automatico.")

    lan = _is_ip(host) and not ipaddress.ip_address(host).is_global
    if cert.subject == cert.issuer:
        add("Certificato TLS Autofirmato", "low" if lan else "medium", 3.7 if lan else 5.3, "CWE-295", "cert_untrusted",
            "Il certificato non è emesso da una CA riconosciuta: chi si collega non può distinguere il server da un impostore.",
            "Usare un certificato di una CA pubblica o della CA aziendale.")
    elif trust_error and not expired:
        add("Catena del Certificato TLS Non Verificabile", "low" if lan else "medium", 3.7 if lan else 5.3, "CWE-295", "cert_untrusted",
            f"La verifica della catena non riesce: {trust_error}. Può mancare il certificato intermedio o la CA può essere privata.",
            "Installare la catena completa (fullchain) o un certificato di una CA riconosciuta.")
    if not _is_ip(host) and not any(_name_matches(host, n) for n in names):
        add("Certificato TLS Emesso per un Altro Nome", "medium", 5.3, "CWE-297", "cert_name_mismatch",
            f"Nessuno dei nomi del certificato corrisponde a {host}.", "Emettere un certificato che includa il nome usato dai client.")

    key = cert.public_key()
    if (isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048) or (isinstance(key, ec.EllipticCurvePublicKey) and key.key_size < 224):
        add("Chiave del Certificato TLS Troppo Corta", "medium", 5.9, "CWE-326", "cert_weak_key",
            f"La chiave è di {key.key_size} bit.", "Usare RSA da almeno 2048 bit o ECDSA P-256.")
    algorithm = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
    if algorithm in ("md5", "sha1") and cert.subject != cert.issuer:
        add("Certificato TLS Firmato con un Algoritmo Obsoleto", "medium", 5.9, "CWE-328", "cert_weak_signature",
            f"La firma usa {algorithm.upper()}, soggetto a collisioni.", "Riemettere il certificato con SHA-256.")
    return out


async def _audit_tls(host: str, port: int, proxy_url: Optional[str]) -> Optional[Tuple[str, List[Dict[str, Any]]]]:
    """(negotiated version, findings), or None when the port does not speak TLS."""
    try:
        tls = await _handshake(host, port, _tls_context(), proxy_url)
    except Exception:
        return None
    version, cipher = tls.version() or "", (tls.cipher() or ("",))[0]
    findings: List[Dict[str, Any]] = []

    trusted = ssl.create_default_context(cafile=certifi.where())
    trusted.check_hostname = False  # names are compared separately, to say exactly what is wrong
    trust_error = ""
    try:
        await _handshake(host, port, trusted, proxy_url)
    except ssl.SSLCertVerificationError as exc:
        trust_error = exc.verify_message or "certificato non attendibile"
    except Exception:
        pass  # e.g. only old protocol versions: reported below
    der = tls.getpeercert(True)
    if der:
        try:
            findings.extend(_certificate_findings(host, port, der, trust_error))
        except ValueError:
            pass

    async def accepts(ctx_args: Dict[str, Any]) -> str:
        try:
            result = await _handshake(host, port, _tls_context(**ctx_args), proxy_url)
            return f"{result.version()} {(result.cipher() or ('?',))[0]}"
        except Exception:  # refused, or this OpenSSL build cannot offer it: only a success proves something
            return ""

    old = [r for v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1) if (r := await accepts({"minimum": v, "maximum": v}))]
    if old:
        findings.append(_finding(
            "native_ssl", host, port, "tls", "Protocolli TLS/SSL Obsoleti Abilitati", "medium", 5.9, cwe_id="CWE-326", signature="weak_tls",
            description="Il server accetta versioni di TLS deprecate dal 2021 (RFC 8996), prive delle protezioni attuali.",
            evidence=f"{host}:{port}\nHandshake riusciti:\n- " + "\n- ".join(old) + f"\nVersione migliore negoziata: {version}",
            remediation="Consentire solo TLS 1.2 e TLS 1.3.",
            mitre_tactic="Credential Access", mitre_technique="T1557 - Adversary-in-the-Middle",
            ai_insight="Non conforme a PCI DSS v4.0.",
        ))
    weak = await accepts({"maximum": ssl.TLSVersion.TLSv1_2, "ciphers": "aNULL:eNULL:RC4:3DES:DES"})
    if weak:
        findings.append(_finding(
            "native_ssl", host, port, "tls", "Cipher Suite TLS Deboli Abilitate", "medium", 5.9, cwe_id="CWE-326", signature="weak_ciphers",
            description="Il server accetta una cipher suite senza autenticazione, senza cifratura o con algoritmi superati.",
            evidence=f"{host}:{port}\nHandshake riuscito con {weak}", remediation="Disabilitare aNULL, eNULL, RC4, DES e 3DES.",
            mitre_tactic="Credential Access", mitre_technique="T1557 - Adversary-in-the-Middle",
        ))
    return f"{version} {cipher}", findings


async def run_native_ssl_scan(
    targets: Any,
    log_callback: Optional[Callable[[str, str], Any]] = None,
    proxy_url: Optional[str] = None,
    discovered_hosts: Optional[List[Dict[str, Any]]] = None,
    should_stop: StopCheck = None,
    status: Optional[EngineStatus] = None,
) -> List[Dict[str, Any]]:
    """Protocol versions, ciphers and certificate of every port that speaks TLS (STARTTLS included)."""
    status = status if status is not None else EngineStatus()
    log = _logger(log_callback)
    endpoints = [(h, p) for (h, p), service in _endpoints(targets, discovered_hosts).items() if p not in _NOT_TLS_PORTS and service != "http"]
    sem = asyncio.Semaphore(4 if proxy_url else 12)
    findings: List[Dict[str, Any]] = []
    audited = 0

    async def audit(host: str, port: int) -> None:
        nonlocal audited
        async with sem:
            if should_stop and should_stop():
                return
            result = await _audit_tls(host, port, proxy_url)
            if result:
                audited += 1
                log("INFO", f"[Native SSL] {host}:{port} TLS attivo ({result[0]}), {len(result[1])} rilievi.")
                findings.extend(result[1])

    await asyncio.gather(*(audit(h, p) for h, p in endpoints))
    if should_stop and should_stop():
        status.degrade("partial", "interrotto dall'utente")
    elif not audited:
        status.degrade("ok", "nessun servizio TLS rilevato")
        log("INFO", "[Native SSL] Nessun servizio TLS rilevato.")
    status.findings = len(findings)
    return findings


# ==========================================
# 4. WEB APPLICATION MODULE
# ==========================================

def _has(*needles: str) -> Callable[[bytes], bool]:
    """All the strings are present (case-insensitive)."""
    wanted = [n.lower().encode() for n in needles]
    return lambda body: all(n in body.lower() for n in wanted)


def _matches(pattern: str) -> Callable[[bytes], bool]:
    rx = re.compile(pattern.encode(), re.IGNORECASE | re.MULTILINE)
    return lambda body: bool(rx.search(body))


_ENV = _matches(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:PASS(?:WORD)?|SECRET|KEY|TOKEN|DATABASE_URL|DB_HOST|DB_USER(?:NAME)?|APP_ENV)\s*=")
_SQL = _matches(r"^\s*(?:CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)")
_PRIVATE_KEY = _matches(r"^-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
_API_DOC = _matches(r"\"(?:swagger|openapi)\"\s*:\s*\"\d")

# (path, title, severity, cvss, cwe, validator). The status code alone never counts: many sites answer 200 to anything.
SENSITIVE_PATHS: List[Tuple[str, str, str, float, str, Callable[[bytes], bool]]] = [
    ("/.env", "File di configurazione ambiente (.env) esposto", "critical", 9.1, "CWE-552", _ENV),
    ("/.env.local", "File di configurazione ambiente (.env.local) esposto", "critical", 9.1, "CWE-552", _ENV),
    ("/.env.production", "File di configurazione ambiente (.env.production) esposto", "critical", 9.1, "CWE-552", _ENV),
    ("/.env.backup", "Copia di backup del file .env esposta", "critical", 9.1, "CWE-552", _ENV),
    ("/.git/HEAD", "Repository Git esposto pubblicamente (/.git/HEAD)", "high", 7.5, "CWE-538", _matches(r"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)")),
    ("/.svn/wc.db", "Repository Subversion esposto pubblicamente", "high", 7.5, "CWE-538", lambda b: b.startswith(b"SQLite format 3")),
    ("/.hg/requires", "Repository Mercurial esposto pubblicamente", "high", 7.5, "CWE-538", _matches(r"^revlogv1\s*$")),
    ("/.DS_Store", "File .DS_Store esposto (elenco dei file)", "low", 3.7, "CWE-538", lambda b: b[4:8] == b"Bud1"),
    ("/.htpasswd", "File .htpasswd esposto", "high", 7.5, "CWE-552", _matches(r"^[\w.@-]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$[56]\$)")),
    ("/.aws/credentials", "Credenziali AWS esposte", "critical", 9.8, "CWE-552", _has("aws_secret_access_key")),
    ("/.docker/config.json", "Credenziali Docker Registry esposte", "high", 8.6, "CWE-552", _has('"auths"', '"auth"')),
    ("/.npmrc", "Token npm esposto", "high", 8.6, "CWE-552", _has("_authtoken=")),
    ("/.vscode/sftp.json", "Credenziali SFTP dell'editor esposte", "high", 8.6, "CWE-552", _has('"host"', '"username"')),
    ("/id_rsa", "Chiave privata SSH esposta", "critical", 9.8, "CWE-552", _PRIVATE_KEY),
    ("/.ssh/id_rsa", "Chiave privata SSH esposta (.ssh)", "critical", 9.8, "CWE-552", _PRIVATE_KEY),
    ("/server.key", "Chiave privata del server esposta", "critical", 9.8, "CWE-552", _PRIVATE_KEY),
    ("/wp-config.php.bak", "Backup di wp-config.php esposto", "critical", 9.1, "CWE-530", _has("db_password")),
    ("/wp-config.php~", "Copia temporanea di wp-config.php esposta", "critical", 9.1, "CWE-530", _has("db_password")),
    ("/config.php.bak", "Backup di config.php esposto", "high", 8.6, "CWE-530", _has("<?php")),
    ("/web.config", "File web.config esposto", "medium", 5.3, "CWE-538", _has("<configuration", "</")),
    ("/backup.sql", "Dump di database esposto (backup.sql)", "critical", 9.1, "CWE-530", _SQL),
    ("/dump.sql", "Dump di database esposto (dump.sql)", "critical", 9.1, "CWE-530", _SQL),
    ("/database.sql", "Dump di database esposto (database.sql)", "critical", 9.1, "CWE-530", _SQL),
    ("/backup.zip", "Archivio di backup esposto (backup.zip)", "high", 7.5, "CWE-530", lambda b: b.startswith(b"PK\x03\x04")),
    ("/backup.tar.gz", "Archivio di backup esposto (backup.tar.gz)", "high", 7.5, "CWE-530", lambda b: b.startswith(b"\x1f\x8b\x08")),
    ("/actuator/env", "Spring Boot Actuator /env esposto", "high", 7.5, "CWE-200", _has('"propertysources"')),
    ("/actuator", "Spring Boot Actuator esposto", "medium", 5.3, "CWE-200", _has('"_links"', "actuator")),
    ("/actuator/health", "Spring Boot Actuator Health Endpoint esposto", "info", 0.0, "CWE-200", _matches(r"\A\s*\{\s*\"status\"\s*:\s*\"(?:UP|DOWN|UNKNOWN)\"")),
    ("/phpinfo.php", "Script phpinfo() esposto pubblicamente", "medium", 5.3, "CWE-200", _has("phpinfo()", "php version")),
    ("/info.php", "Script phpinfo() esposto pubblicamente (info.php)", "medium", 5.3, "CWE-200", _has("phpinfo()", "php version")),
    ("/server-status", "Apache Server Status esposto pubblicamente", "medium", 5.3, "CWE-200", _has("apache server status")),
    ("/server-info", "Apache Server Info esposto pubblicamente", "medium", 5.3, "CWE-200", _has("apache server information")),
    ("/nginx_status", "Pagina di stato di Nginx esposta", "low", 3.7, "CWE-200", _has("active connections:", "server accepts handled")),
    ("/elmah.axd", "Registro errori ELMAH esposto", "medium", 5.3, "CWE-532", _has("error log for", "elmah")),
    ("/trace.axd", "Traccia delle richieste ASP.NET esposta", "medium", 5.3, "CWE-215", _has("application trace")),
    ("/debug/pprof/", "Profiler Go pprof esposto", "medium", 5.3, "CWE-215", _has("/debug/pprof/", "goroutine")),
    ("/console", "Console interattiva Werkzeug esposta", "critical", 9.8, "CWE-489", _has("interactive console", "werkzeug")),
    ("/metrics", "Metriche Prometheus esposte", "low", 3.7, "CWE-200", _matches(r"^# (?:HELP|TYPE) \w+")),
    ("/wp-json/wp/v2/users", "Elenco utenti WordPress accessibile", "low", 3.7, "CWE-200", _matches(r"\A\s*\[\s*\{\s*\"id\"\s*:\s*\d+.*\"slug\"\s*:")),
    ("/swagger.json", "Specifiche API Swagger esposte (swagger.json)", "info", 0.0, "CWE-200", _API_DOC),
    ("/openapi.json", "Specifiche API OpenAPI esposte (openapi.json)", "info", 0.0, "CWE-200", _API_DOC),
    ("/v2/api-docs", "Specifiche API Swagger esposte (/v2/api-docs)", "info", 0.0, "CWE-200", _API_DOC),
    ("/v3/api-docs", "Specifiche API OpenAPI esposte (/v3/api-docs)", "info", 0.0, "CWE-200", _API_DOC),
    ("/robots.txt", "File robots.txt rilevato", "info", 0.0, "", _matches(r"^\s*(?:User-agent|Disallow|Sitemap)\s*:")),
    ("/.well-known/security.txt", "File security.txt (.well-known) rilevato", "info", 0.0, "", _matches(r"^\s*Contact\s*:")),
]

_DEFAULT_WEB_CHECKS = ("headers", "cookies", "cors", "sensitive_files")
_SESSION_COOKIE_RE = re.compile(r"sess|sid\b|auth|token|jwt|login|remember", re.IGNORECASE)
_SQL_ERROR_RE = re.compile(
    r"you have an error in your sql syntax|warning.{0,40}\bmysqli?_|unclosed quotation mark after the character string|"
    r"quoted string not properly terminated|pg_query\(\)|unterminated quoted string at or near|syntax error at or near \"|"
    r"sqlite3?\.OperationalError|SQLITE_ERROR|SQLSTATE\[\w+\]|ORA-\d{5}|Microsoft OLE DB Provider for SQL Server", re.IGNORECASE)


def _preview(body: bytes, secret: bool) -> str:
    """Excerpt for the report. Values of files with credentials are masked: the report itself travels by e-mail."""
    text = body[:600].decode("utf-8", "replace")
    if "\x00" in text or text.count("\ufffd") > 5:
        return f"(contenuto binario, SHA-256 dei primi {len(body)} byte: {hashlib.sha256(body).hexdigest()})"
    if secret:
        keys = re.findall(r"^\s*(?:export\s+)?\"?([A-Za-z_][\w.-]{1,60})\"?\s*[=:]", text, re.MULTILINE)
        return f"Voci presenti (valori omessi): {', '.join(keys[:20]) or '-'}"
    return text[:250]


class _Inputs(HTMLParser):
    """GET parameters of a page: links with a query and forms with method GET."""

    def __init__(self, page_url: str) -> None:
        super().__init__()
        self.page_url, self.urls, self._form = page_url, [], None  # type: ignore[var-annotated]

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag == "a" and "?" in a.get("href", ""):
            self.urls.append(a["href"])
        elif tag == "form":
            self._form = a.get("action", "") if a.get("method", "get").lower() == "get" else None
        elif tag in ("input", "select", "textarea") and self._form is not None and a.get("name"):
            self.urls.append(f"{self._form.split('?')[0]}?{urllib.parse.urlencode({a['name']: a.get('value') or '1'})}")

    def same_origin(self, limit: int = 15) -> List[str]:
        base = urllib.parse.urlsplit(self.page_url)
        out: Dict[Tuple[str, Tuple[str, ...]], str] = {}
        for raw in self.urls:
            try:
                parts = urllib.parse.urlsplit(urllib.parse.urljoin(self.page_url, raw))
            except ValueError:
                continue
            # A link named logout/delete does what it says even with GET
            if (parts.scheme, parts.netloc) != (base.scheme, base.netloc) or re.search(r"log-?out|sign-?out|delete|remove|unsubscribe", raw, re.IGNORECASE):
                continue
            names = tuple(k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
            if names:
                out.setdefault((parts.path, names), urllib.parse.urlunsplit(parts._replace(fragment="")))
        return list(out.values())[:limit]


class _WebAudit:
    def __init__(self, client: httpx.AsyncClient, url: str, proxied: bool, log: LogFn, should_stop: StopCheck) -> None:
        self.client, self.url, self.log = client, url, log
        self.should_stop = should_stop or (lambda: False)
        self.total_timeout = 40.0 if proxied else 15.0
        self.findings: List[Dict[str, Any]] = []
        self.errors = 0
        self.page: Optional[HttpResult] = None
        self.host, self.port, self.https, self.origin = "", 0, False, ""

    def add(self, title: str, severity: str, cvss: float, cwe: str, **extra: Any) -> None:
        self.findings.append(_finding(
            "native_web", self.host, self.port, "https" if self.https else "http", title, severity, cvss, cwe_id=cwe, **extra,
        ))

    async def get(self, url: str, **kwargs: Any) -> Optional[HttpResult]:
        """GET without redirects. None on network errors, which are counted."""
        try:
            return await bounded_request(self.client, "GET", url, max_bytes=65536, total_timeout=self.total_timeout, **kwargs)
        except (httpx.HTTPError, httpx.InvalidURL, asyncio.TimeoutError, OSError, ValueError):
            self.errors += 1
            return None

    async def load(self) -> bool:
        try:
            self.page = await safe_get(self.client, self.url, total_timeout=self.total_timeout)
        except Exception as exc:
            self.log("WARN", f"[Native Web] {self.url} non raggiungibile: {type(exc).__name__}")
            return False
        final = self.page.url
        self.host, self.https = final.host, final.scheme == "https"
        self.port = final.port or (443 if self.https else 80)
        self.origin = f"{final.scheme}://{url_host(final.host)}" + (f":{final.port}" if final.port else "")
        return True

    def headers(self) -> None:
        page = self.page
        headers = page.headers
        csp = headers.get("content-security-policy", "")
        if page.status < 300 or page.status >= 400:  # redirects carry no document to protect
            missing = []
            if not csp:
                missing.append("Content-Security-Policy")
            if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
                missing.append("X-Frame-Options (o CSP frame-ancestors)")
            if headers.get("x-content-type-options", "").strip().lower() != "nosniff":
                missing.append("X-Content-Type-Options: nosniff")
            max_age = re.search(r"max-age\s*=\s*\"?(\d+)", headers.get("strict-transport-security", ""), re.IGNORECASE)
            if self.https and not _is_ip(self.host) and not (max_age and int(max_age.group(1)) > 0):
                missing.append("Strict-Transport-Security")
            if missing:
                self.add(
                    f"Mancanza degli Header di Sicurezza HTTP ({len(missing)} assenti)", "low", 3.1, "CWE-693",
                    description="L'applicazione web non include header protettivi standard raccomandati da OWASP.",
                    evidence=f"URL: {page.url}\nHeader di sicurezza mancanti:\n- " + "\n- ".join(missing),
                    remediation="Configurare il web server per inviare gli header indicati.",
                    mitre_tactic="Initial Access", mitre_technique="T1189 - Drive-by Compromise",
                    ai_insight="Aumenta l'esposizione a clickjacking, downgrade HTTP e MIME sniffing.",
                )
        if not self.https and 200 <= page.status < 300 and "html" in headers.get("content-type", "").lower():
            self.add(
                "Sito Web Servito in Chiaro (HTTP)", "low", 3.7, "CWE-319",
                description="La pagina è servita senza cifratura e senza rimandare a HTTPS: contenuti e credenziali sono leggibili in transito.",
                evidence=f"URL: {page.url}\nHTTP {page.status}, nessun redirect verso HTTPS",
                remediation="Attivare HTTPS e rimandare tutto il traffico HTTP con un redirect 301.",
                mitre_tactic="Credential Access", mitre_technique="T1557 - Adversary-in-the-Middle",
            )
        disclosed = [
            f"{name}: {headers[name][:200]}" for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator")
            if headers.get(name) and (name != "Server" or re.search(r"\d", headers[name]))
        ]
        if disclosed:
            self.add(
                "Information Disclosure: Versioni del Software Web Rivelate negli Header", "low", 3.1, "CWE-200",
                description="Gli header di risposta indicano nome e versione del software.",
                evidence=f"URL: {page.url}\nHeader individuati:\n" + "\n".join(disclosed),
                remediation="Disattivare i dettagli (server_tokens off, ServerTokens Prod, expose_php = Off).",
                mitre_tactic="Reconnaissance", mitre_technique="T1592 - Gather Victim Host Information",
            )
        if re.search(rb"<title>\s*Index of /", page.body, re.IGNORECASE):
            self.add(
                "Elenco dei File della Directory Abilitato", "medium", 5.3, "CWE-548",
                description="Il server mostra l'elenco dei file quando manca una pagina indice.", evidence=f"URL: {page.url}\nTitolo: Index of /",
                remediation="Disattivare autoindex / Options Indexes.", mitre_technique="T1083 - File and Directory Discovery",
            )

    def cookies(self) -> None:
        rows, serious = [], False
        for raw in self.page.headers.get_list("set-cookie"):
            first, *attrs = raw.split(";")
            name = first.split("=", 1)[0].strip()
            flags = {a.split("=", 1)[0].strip().lower() for a in attrs}
            session = bool(_SESSION_COOKIE_RE.search(name)) and not re.search(r"csrf|xsrf", name, re.IGNORECASE)
            missing = []
            if "httponly" not in flags and not re.search(r"csrf|xsrf", name, re.IGNORECASE):  # those are read by scripts by design
                missing.append("HttpOnly")
            if self.https and "secure" not in flags:
                missing.append("Secure")
            serious = serious or (session and bool(missing))
            if "samesite" not in flags:
                missing.append("SameSite")
            if missing:
                rows.append(f"{name[:80]}: manca {', '.join(missing)}")
        if rows:
            self.add(
                "Flag di Sicurezza Incompleti per i Cookie", "medium" if serious else "low", 5.3 if serious else 3.1, "CWE-1004" if serious else "CWE-614",
                description="Uno o più cookie sono impostati senza i flag protettivi raccomandati.",
                evidence=f"URL: {self.page.url}\n" + "\n".join(rows[:30]),
                remediation="Impostare HttpOnly, Secure e SameSite su tutti i cookie di sessione.",
                mitre_tactic="Credential Access", mitre_technique="T1539 - Steal Web Session Cookie",
            )

    async def cors(self) -> None:
        url = str(self.page.url)
        for origin, what in (
            ("https://evil.urielscan.test", "qualsiasi origine"),
            (f"https://{self.host}.evil.urielscan.test", "origini che iniziano con il nome del sito"),
            ("null", "l'origine 'null' (iframe in sandbox)"),
        ):
            res = await self.get(url, headers={"Origin": origin})
            if res is None:
                return
            allowed = res.headers.get("access-control-allow-origin", "").strip()
            if allowed != origin:
                continue  # "*" with credentials is refused by every browser: not exploitable
            credentials = res.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
            self.add(
                "CORS Arbitrary Origin Reflection con Credenziali" if credentials else "CORS: Origine Arbitraria Accettata Senza Credenziali",
                "high" if credentials else "low", 7.5 if credentials else 3.1, "CWE-942",
                description=f"Il server accetta {what}" + (" insieme ai cookie: un altro sito può leggere i dati dell'utente autenticato." if credentials else "; i dati riservati restano protetti perché i cookie non sono ammessi."),
                evidence=f"URL: {url}\nRequest Origin: {origin}\nAccess-Control-Allow-Origin: {allowed}\nAccess-Control-Allow-Credentials: {credentials}",
                remediation="Confrontare l'header Origin con un elenco esatto di domini autorizzati.",
                mitre_tactic="Initial Access", mitre_technique="T1189 - Drive-by Compromise",
            )
            return

    async def sensitive_files(self) -> None:
        # What the site answers to a path that cannot exist: a rule satisfied by that page proves nothing
        baseline = await self.get(f"{self.origin}/{secrets.token_hex(12)}.txt")
        if baseline is None:
            return
        sem = asyncio.Semaphore(5)

        async def check(path: str, title: str, severity: str, cvss: float, cwe: str, valid: Callable[[bytes], bool]) -> None:
            async with sem:
                if self.should_stop() or self.errors > 5:
                    return
                res = await self.get(f"{self.origin}{path}")
            if res is None or res.status != 200 or not valid(res.body) or (baseline.status == 200 and valid(baseline.body)):
                return
            secret = severity in ("critical", "high")
            self.add(
                title, severity, cvss, cwe,
                description=f"Il percorso '{path}' è accessibile pubblicamente e il contenuto corrisponde al tipo di file atteso.",
                evidence=f"URL: {self.origin}{path}\nHTTP 200 OK\n{_preview(res.body, secret)}",
                remediation="Nessuna azione necessaria." if severity == "info" else
                f"Bloccare l'accesso a '{path}'" + (" e sostituire subito le credenziali contenute, da considerare compromesse." if secret else "."),
                mitre_tactic="Credential Access" if secret else "Discovery",
                mitre_technique="T1552.001 - Credentials In Files" if secret else "T1083 - File and Directory Discovery",
            )

        await asyncio.gather(*(check(*row) for row in SENSITIVE_PATHS))

    async def injections(self, sqli: bool, xss: bool) -> None:
        """Only when the user asked for it: harmless probes on GET parameters found in the page."""
        parser = _Inputs(str(self.page.url))
        try:
            parser.feed(self.page.text)
        except (AssertionError, ValueError):
            pass
        for url in parser.same_origin():
            parts = urllib.parse.urlsplit(url)
            params = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
            original = await self.get(url)
            if original is None:
                continue
            for name in dict.fromkeys(k for k, _ in params):
                if self.should_stop() or self.errors > 5:
                    return

                def variant(suffix: str) -> str:
                    query = urllib.parse.urlencode([(k, v + suffix if k == name else v) for k, v in params])
                    return urllib.parse.urlunsplit(parts._replace(query=query))

                if sqli and not _SQL_ERROR_RE.search(original.text):
                    broken = await self.get(variant("'"))
                    error = _SQL_ERROR_RE.search(broken.text) if broken else None
                    # An escaped quote must make the error go away, or the message has nothing to do with our quote
                    balanced = await self.get(variant("''")) if error else None
                    if error and balanced and not _SQL_ERROR_RE.search(balanced.text):
                        self.add(
                            "SQL Injection (error-based)", "high", 8.6, "CWE-89",
                            description=f"Un apice nel parametro '{name}' provoca un errore SQL, che scompare raddoppiandolo: l'input entra nella query.",
                            evidence=f"URL: {variant(chr(39))}\nparam: {name}\nErrore: {error.group(0)[:200]}",
                            remediation="Usare query parametrizzate.", mitre_tactic="Initial Access", mitre_technique="T1190 - Exploit Public-Facing Application",
                        )
                if xss:
                    token = f"ur{secrets.token_hex(3)}"
                    res = await self.get(variant(f"{token}<\"'>"))
                    if res and "html" in res.headers.get("content-type", "").lower() and f"{token}<\"'>" in res.text:
                        self.add(
                            "Cross-Site Scripting (XSS) Riflesso", "medium", 6.1, "CWE-79",
                            description=f"Il parametro '{name}' è riportato nella pagina senza codifica dei caratteri HTML.",
                            evidence=f"URL: {variant(token + '<')}\nparam: {name}\nRiflesso: {html.escape(token)}<\"'>",
                            remediation="Codificare l'output in base al contesto e adottare una Content-Security-Policy.",
                            mitre_tactic="Initial Access", mitre_technique="T1189 - Drive-by Compromise",
                        )


async def run_native_web_scan(
    targets: Any,
    discovered_hosts: Optional[List[Dict[str, Any]]] = None,
    log_callback: Optional[Callable[[str, str], Any]] = None,
    proxy_url: Optional[str] = None,
    web_checks: Optional[List[str]] = None,
    should_stop: StopCheck = None,
    status: Optional[EngineStatus] = None,
) -> List[Dict[str, Any]]:
    """Web audit. web_checks None = the passive checks and the sensitive files; injections only if named."""
    status = status if status is not None else EngineStatus()
    log = _logger(log_callback)
    checks = set(_DEFAULT_WEB_CHECKS if web_checks is None else web_checks)
    if not checks - {"ssl"}:
        status.degrade("ok", "nessun controllo Web selezionato")
        return []

    parsed = [t for t in parse_targets(targets)[0] if not t.is_group]
    if discovered_hosts or any(not t.scheme for t in parsed):
        urls, omitted = await discover_web_urls(targets, discovered_hosts, proxy_url, should_stop, log_callback)
        if omitted:
            status.degrade("partial", f"{omitted} servizi Web non analizzati")
    else:
        urls = [t.raw for t in parsed]
    if not urls:
        status.degrade("skipped", "nessun servizio Web raggiungibile")
        return []

    findings: List[Dict[str, Any]] = []
    unreachable, audited = 0, set()
    async with _http_client(proxy_url) as client:
        for url in urls:
            if should_stop and should_stop():
                status.degrade("partial", "interrotto dall'utente")
                break
            log("INFO", f"[Native Web] Analisi applicativa OWASP per {url}...")
            audit = _WebAudit(client, url, bool(proxy_url), log, should_stop)
            if not await audit.load():
                unreachable += 1
                continue
            page = str(audit.page.url)
            if page in audited:
                continue  # two addresses leading to the same page
            first_on_origin = not any(p.startswith(audit.origin + "/") or p == audit.origin for p in audited)
            audited.add(page)
            head = audit.page.body[:3000].decode("utf-8", "replace").lower()
            if audit.page.status in (403, 429, 503) and ("cf-ray" in audit.page.headers or "captcha" in head or "just a moment" in head):
                log("WARN", f"[Native Web] {url}: risposta di un WAF/CAPTCHA (HTTP {audit.page.status}), il sito vero non è stato analizzato.")
                status.degrade("partial", f"{url[:80]}: bloccato da WAF/CAPTCHA")
            try:
                if "headers" in checks:
                    audit.headers()
                if "cookies" in checks:
                    audit.cookies()
                if "cors" in checks:
                    await audit.cors()
                if "sensitive_files" in checks and first_on_origin:
                    await audit.sensitive_files()
                if {"sqli_probe", "xss_probe"} & checks:
                    await audit.injections("sqli_probe" in checks, "xss_probe" in checks)
            except Exception as exc:
                log("ERROR", f"[Native Web] {url}: {type(exc).__name__}: {str(exc)[:200]}")
                status.degrade("partial", f"{url[:80]}: {type(exc).__name__}")
            if audit.errors > 5:
                status.degrade("partial", f"{url[:80]}: il sito ha smesso di rispondere")
            findings.extend(audit.findings)

    if unreachable:
        status.degrade("partial" if audited else "failed", f"{unreachable} URL non raggiungibili")
    status.findings = len(findings)
    return findings
