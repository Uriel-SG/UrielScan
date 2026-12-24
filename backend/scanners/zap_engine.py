import os
import re
import html
import json
import time
import shutil
import socket
import tempfile
import asyncio
import platform
import subprocess
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
import httpx

from backend.scanners.archive_utils import (
    cached_probe, github_asset_sha256, safe_extract_tar, safe_extract_zip, stream_download,
)
from backend.scanners.common import EngineStatus, parse_targets, run_process
from backend.scanners.tor_engine import validate_proxy_url

BASE_DIR = Path(__file__).resolve().parent.parent.parent
BIN_DIR = BASE_DIR / "bin"
BIN_DIR.mkdir(parents=True, exist_ok=True)

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_MAX_URLS = 20

KNOWN_ZAP_PATHS = [
    r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
    r"C:\Program Files\OWASP\Zed Attack Proxy\zap.bat",
    r"C:\Program Files (x86)\OWASP\Zed Attack Proxy\zap.bat",
    "/usr/share/zaproxy/zap.sh",
    "/usr/bin/zaproxy",
    "/usr/local/bin/zaproxy",
    "/opt/zaproxy/zap.sh",
    "/Applications/ZAP.app/Contents/Java/zap.sh",
]


def _clean_html(raw: Any) -> str:
    txt = _HTML_TAG_RE.sub(" ", str(raw or ""))
    txt = html.unescape(txt)
    return re.sub(r"\s+", " ", txt).strip()


def _zap_api_request(base_url: str, path: str, params: Optional[Dict[str, str]] = None, api_key: str = "", timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    q = dict(params or {})
    if api_key:
        q["apikey"] = api_key
    qs = f"?{urllib.parse.urlencode(q)}" if q else ""
    url = f"{base_url.rstrip('/')}{path}{qs}"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "UrielScan-ZAP/1.0"})
    try:
        # No environment proxy: the daemon is local and the URL carries its API key
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read(32 * 1024 * 1024).decode("utf-8", errors="replace"))
            return data if isinstance(data, dict) else None
    except Exception:
        return None


def _check_java_major(java_bin: str) -> int:
    def _ask() -> int:
        try:
            proc = subprocess.run([java_bin, "-version"], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return 0
        out = (proc.stderr or "") + "\n" + (proc.stdout or "")
        m = re.search(r'(?:version\s+"|openjdk\s+)(\d+)(?:\.(\d+))?', out, re.IGNORECASE)
        if not m:
            return 0
        maj = int(m.group(1))
        return int(m.group(2) or 0) if maj == 1 else maj

    return cached_probe("java", java_bin, _ask) or 0


def _find_java_bin(min_major: int = 17) -> Optional[str]:
    java_exe = "java.exe" if platform.system() == "Windows" else "java"
    candidates: List[str] = []

    for cand in sorted(BIN_DIR.glob(f"jre/**/bin/{java_exe}"), reverse=True):
        if cand.is_file():
            candidates.append(str(cand))

    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        jh_bin = Path(java_home) / "bin" / java_exe
        if jh_bin.is_file():
            candidates.append(str(jh_bin))

    sys_java = shutil.which("java")
    if sys_java:
        candidates.append(sys_java)

    if platform.system() == "Windows":
        for p in (
            r"C:\Program Files\ZAP\Zed Attack Proxy\jre\bin\java.exe",
            r"C:\Program Files\OWASP\Zed Attack Proxy\jre\bin\java.exe",
        ):
            if Path(p).is_file():
                candidates.append(p)
        adopt_dir = Path(r"C:\Program Files\Eclipse Adoptium")
        if adopt_dir.is_dir():
            for cand in sorted(adopt_dir.glob("*/bin/java.exe"), reverse=True):
                candidates.append(str(cand))

    seen = set()
    for c in candidates:
        if c in seen or not Path(c).is_file():
            continue
        seen.add(c)
        if _check_java_major(c) >= min_major:
            return c
    return None


def _extract_zap_version_label(zap_bin_path: Path) -> str:
    parent = zap_bin_path.parent
    for jar in sorted(parent.glob("zap-*.jar"), reverse=True):
        m = re.search(r"zap-([0-9]+\.[0-9]+\.[0-9]+)", jar.name)
        if m:
            return f"OWASP ZAP {m.group(1)} (CLI)"
    m = re.search(r"ZAP[_-]([0-9]+\.[0-9]+\.[0-9]+)", parent.name, re.IGNORECASE)
    if m:
        return f"OWASP ZAP {m.group(1)} (CLI)"
    return "OWASP ZAP CLI"


def detect_zap() -> Dict[str, Any]:
    """Detects either a running OWASP ZAP daemon API or a local OWASP ZAP CLI installation."""
    zap_url = os.getenv("URIELSCAN_ZAP_URL", "http://127.0.0.1:8080").strip()
    api_key = os.getenv("URIELSCAN_ZAP_API_KEY", "").strip()

    # 1. Fast probe against running ZAP API daemon (0.45s so UI status never stalls)
    if zap_url:
        ver_data = _zap_api_request(zap_url, "/JSON/core/view/version/", api_key=api_key, timeout=0.45)
        if ver_data and "version" in ver_data:
            return {
                "installed": True,
                "mode": "api",
                "version": f"ZAP {ver_data['version']} (API)",
                "path": zap_url,
            }

    return _detect_zap_cli()


def _detect_zap_cli() -> Dict[str, Any]:
    """Local ZAP installation, ignoring any running daemon."""
    # 2. Check portable ZAP in bin/zap (requires usable Java 17+ or adjacent JRE)
    target_script = "zap.bat" if platform.system() == "Windows" else "zap.sh"
    for sub_bin in sorted(BIN_DIR.glob(f"zap/**/{target_script}"), reverse=True):
        if sub_bin.is_file():
            has_local_jre = (sub_bin.parent / "jre").is_dir()
            if has_local_jre or _find_java_bin(17):
                return {
                    "installed": True,
                    "mode": "cli",
                    "version": _extract_zap_version_label(sub_bin),
                    "path": str(sub_bin),
                }

    # 3. Check local PATH binaries
    for cmd_name in ("zap.bat", "zap.sh", "zaproxy", "zap"):
        found = shutil.which(cmd_name)
        if found:
            return {
                "installed": True,
                "mode": "cli",
                "version": _extract_zap_version_label(Path(found)),
                "path": found,
            }

    # 4. Check standard install directories
    for p_str in KNOWN_ZAP_PATHS:
        p_obj = Path(p_str)
        if p_obj.is_file():
            return {
                "installed": True,
                "mode": "cli",
                "version": _extract_zap_version_label(p_obj),
                "path": p_str,
            }

    return {"installed": False, "mode": "none", "version": "", "path": ""}


_CONFIDENCE = {"false positive": 0, "low": 1, "medium": 2, "high": 3, "confirmed": 4, "user confirmed": 4}


def _zap_confidence(value: Any) -> int:
    """0 = false positive ... 4 = confirmed. The API answers in words, the XML report in numbers."""
    text = str(value if value is not None else "").strip().lower()
    return int(text) if text.isdigit() else _CONFIDENCE.get(text, 2)


def _map_zap_risk(riskcode: Any, confidence: Any, title: str) -> Tuple[str, float]:
    try:
        rc = int(riskcode)
    except (TypeError, ValueError):
        t = str(riskcode or "").lower()
        rc = 3 if t.startswith("high") else 2 if t.startswith("med") else 1 if t.startswith("low") else 0

    conf = _zap_confidence(confidence)
    t_low = title.lower()
    if rc == 3 and conf >= 2 and any(
        kw in t_low for kw in ("sql injection", "remote os command", "command injection", "remote code", "path traversal", "xxe")
    ):
        return "critical", 9.3

    if rc >= 3:
        return ("high", 7.5) if conf >= 2 else ("medium", 5.0)
    if rc == 2:
        return "medium", 5.3
    if rc == 1:
        return "low", 3.1
    return "info", 0.0


def _mitre_for_zap_alert(title: str, cwe_id: str) -> Tuple[str, str]:
    t = title.lower()
    if any(k in t for k in ("sql injection", "xss", "cross site scripting", "command", "traversal")):
        return "Initial Access", "T1190 - Exploit Public-Facing Application"
    if any(k in t for k in ("header", "csp", "hsts", "x-frame", "cookie", "cors")):
        return "Defense Evasion", "T1562 - Impair Defenses"
    if any(k in t for k in ("server leaks", "version", "directory", ".git", ".env", "banner")):
        return "Reconnaissance", "T1592 - Gather Victim Host Information"
    return "Discovery", f"T1190 ({cwe_id or 'Web App Vulnerability'})"


def _extract_host_port(url_str: str, fallback_host: str = "") -> Tuple[str, int, str]:
    s = (url_str or "").strip()
    if not s:
        return fallback_host or "localhost", 80, "http"
    try:
        parsed = urllib.parse.urlparse(s if "://" in s else f"http://{s}")
        scheme = parsed.scheme.lower() or "http"
        host = (parsed.hostname or fallback_host or "localhost").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:  # malformed link found on the target
        return fallback_host or "localhost", 0, "http"
    service = "https" if scheme == "https" or port in (443, 8443) else "http"
    return host, port, service


def parse_zap_alerts(alerts: List[Dict[str, Any]], fallback_host: str = "") -> List[Dict[str, Any]]:
    """Converts OWASP ZAP REST API JSON alerts into normalized UrielScan findings."""
    findings: List[Dict[str, Any]] = []
    for a in alerts:
        if not isinstance(a, dict):
            continue
        if _zap_confidence(a.get("confidence")) == 0:
            continue  # marked as false positive in ZAP
        title = str(a.get("alert") or a.get("name") or "OWASP ZAP Finding").strip()
        sev, cvss = _map_zap_risk(a.get("riskcode", a.get("risk", 0)), a.get("confidence", 2), title)
        url_val = str(a.get("url") or "")
        host, port, service = _extract_host_port(url_val, fallback_host)
        raw_cwe = str(a.get("cweid") or "").strip()
        cwe_id = f"CWE-{raw_cwe}" if raw_cwe.isdigit() and int(raw_cwe) > 0 else ""

        ev_parts = [p for p in [
            f"URL: {url_val}" if url_val else "",
            f"Param: {a.get('param')}" if a.get("param") else "",
            f"Attack: {a.get('attack')}" if a.get("attack") else "",
            f"Evidence: {a.get('evidence')}" if a.get("evidence") else "",
        ] if p]

        tactic, technique = _mitre_for_zap_alert(title, cwe_id)
        findings.append({
            "host": host,
            "port": port,
            "protocol": "tcp",
            "service": service,
            "title": title,
            "severity": sev,
            "cvss": cvss,
            "cve_ids": "",
            "cwe_id": cwe_id,
            "source_engine": "zap",
            "description": _clean_html(a.get("description") or a.get("desc") or title),
            "evidence": " | ".join(ev_parts)[:800],
            "remediation": _clean_html(a.get("solution") or ""),
            "mitre_tactic": tactic,
            "mitre_technique": technique,
        })
    return findings


def parse_zap_xml(xml_content: str, fallback_host: str = "") -> List[Dict[str, Any]]:
    """Parses OWASP ZAP XML quickout report into normalized UrielScan findings."""
    findings: List[Dict[str, Any]] = []
    if not xml_content or not xml_content.strip():
        return findings

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError:
        return findings

    for site in root.findall("site"):
        site_name = site.get("name") or ""
        site_host = site.get("host") or fallback_host
        try:
            site_port = int(site.get("port") or 0)
        except Exception:
            site_port = 0

        alerts_el = site.find("alerts")
        if alerts_el is None:
            continue

        for alert in alerts_el.findall("alertitem"):
            title = (alert.findtext("alert") or alert.findtext("name") or "OWASP ZAP Finding").strip()
            riskcode = alert.findtext("riskcode") or alert.findtext("riskdesc") or "0"
            confidence = alert.findtext("confidence") or "2"
            if _zap_confidence(confidence) == 0:
                continue
            sev, cvss = _map_zap_risk(riskcode, confidence, title)
            raw_cwe = (alert.findtext("cweid") or "").strip()
            cwe_id = f"CWE-{raw_cwe}" if raw_cwe.isdigit() and int(raw_cwe) > 0 else ""

            desc = _clean_html(alert.findtext("desc") or title)
            sol = _clean_html(alert.findtext("solution") or "")

            instance_urls: List[str] = []
            sample_uri = site_name
            sample_ev = ""
            instances = alert.find("instances")
            if instances is not None:
                for inst in instances.findall("instance")[:5]:
                    uri = (inst.findtext("uri") or "").strip()
                    param = (inst.findtext("param") or "").strip()
                    ev = (inst.findtext("evidence") or "").strip()
                    if uri and not sample_uri:
                        sample_uri = uri
                    if ev and not sample_ev:
                        sample_ev = ev
                    if uri:
                        instance_urls.append(f"{uri}{f' (param={param})' if param else ''}")

            host, port, service = _extract_host_port(sample_uri or site_name, site_host)
            if site_port and not port:
                port = site_port

            ev_text = "; ".join(instance_urls[:3])
            if sample_ev:
                ev_text = f"{ev_text} | Match: {sample_ev}" if ev_text else f"Match: {sample_ev}"

            tactic, technique = _mitre_for_zap_alert(title, cwe_id)
            findings.append({
                "host": host,
                "port": port,
                "protocol": "tcp",
                "service": service,
                "title": title,
                "severity": sev,
                "cvss": cvss,
                "cve_ids": "",
                "cwe_id": cwe_id,
                "source_engine": "zap",
                "description": desc,
                "evidence": ev_text[:800],
                "remediation": sol,
                "mitre_tactic": tactic,
                "mitre_technique": technique,
            })
    return findings


def _format_web_urls(targets: str) -> List[str]:
    urls: List[str] = []
    for t in parse_targets(targets)[0]:
        if t.is_group:
            continue
        if t.scheme:
            urls.append(t.raw)
        else:
            # Prefer HTTPS and HTTP for plain host/IP targets
            urls += [t.url("https"), t.url("http")]
    return list(dict.fromkeys(urls))


def _in_scope(alert_url: str, url: str) -> bool:
    try:
        a, b = urllib.parse.urlsplit(alert_url), urllib.parse.urlsplit(url)
        ports = {"http": 80, "https": 443}
        return a.hostname == b.hostname and (a.port or ports.get(a.scheme)) == (b.port or ports.get(b.scheme))
    except ValueError:
        return False


async def _run_zap_api_scan(
    zap_url: str,
    api_key: str,
    urls: List[str],
    zap_mode: str,
    log: Callable[[str, str], None],
    should_stop: Optional[Callable[[], bool]] = None,
    status: Optional[EngineStatus] = None,
) -> List[Dict[str, Any]]:
    status = status if status is not None else EngineStatus()

    async def call(path: str, params: Optional[Dict[str, str]] = None, timeout: float = 10.0) -> Optional[Dict[str, Any]]:
        return await asyncio.to_thread(_zap_api_request, zap_url, path, params, api_key, timeout)

    async def wait_for(kind: str, scan_id: str, seconds: float, what: str) -> None:
        """Wait for a spider/active scan and stop it in the daemon if it overruns or the user stops."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and not (should_stop and should_stop()):
            st = await call(f"/JSON/{kind}/view/status/", {"scanId": scan_id})
            if st and str(st.get("status", "")).isdigit() and int(st["status"]) >= 100:
                return
            await asyncio.sleep(1.5)
        await call(f"/JSON/{kind}/action/stop/", {"scanId": scan_id})
        status.degrade("partial", f"{what} interrotto prima della fine")

    # A baseline must not submit the target's forms: these are global options of the daemon, put back at the end
    saved: Dict[str, str] = {}
    if zap_mode != "full":
        for view, action, param in (("optionPostForm", "setOptionPostForm", "PostForm"), ("optionProcessForm", "setOptionProcessForm", "ProcessForm")):
            current = await call(f"/JSON/spider/view/{view}/")
            done = await call(f"/JSON/spider/action/{action}/", {"Boolean": "false"})
            if not current or not done or done.get("Result") != "OK":
                log("ERROR", "[OWASP ZAP API] Impossibile disattivare l'invio dei form nel daemon: baseline non eseguita.")
                status.degrade("failed", "il daemon ZAP non consente una baseline passiva")
                return []
            saved[action] = str(current.get(param, "true")).lower()

    findings: List[Dict[str, Any]] = []
    scanned = 0
    try:
        for u in urls:
            if should_stop and should_stop():
                status.degrade("partial", "interrotto dall'utente")
                break
            # The daemon keeps alerts of earlier scans: without this, fixed issues would be reported again
            if await call("/JSON/alert/action/deleteAlerts/", {"baseurl": u}) is None:
                status.degrade("partial", "possibili risultati di scansioni precedenti nel daemon ZAP")
            log("INFO", f"[OWASP ZAP API] Spider avviato su {u}...")
            sp = await call("/JSON/spider/action/scan/", {"url": u, "maxChildren": "25"})
            if not sp or "scan" not in sp:
                log("WARN", f"[OWASP ZAP API] Spider rifiutato per {u}")
                status.degrade("partial", f"spider non avviato su {u[:80]}")
                continue
            scanned += 1
            await wait_for("spider", str(sp["scan"]), 180.0, "spider")

            if zap_mode == "full" and not (should_stop and should_stop()):
                log("INFO", f"[OWASP ZAP API] Active Scan avviato su {u}...")
                asc = await call("/JSON/ascan/action/scan/", {"url": u, "recurse": "true"})
                if asc and "scan" in asc:
                    await wait_for("ascan", str(asc["scan"]), 900.0, "active scan")
                else:
                    status.degrade("partial", "active scan non avviato")

            # Passive rules run in the background: read the alerts only when their queue is empty
            deadline = time.monotonic() + 60.0
            while time.monotonic() < deadline:
                left = await call("/JSON/pscan/view/recordsToScan/")
                if not left or str(left.get("recordsToScan", "0")) == "0":
                    break
                await asyncio.sleep(1.0)

            start = 0
            while start < 10_000:
                res = await call("/JSON/core/view/alerts/", {"baseurl": u, "start": str(start), "count": "500"}, 30.0)
                page = res.get("alerts") if res else None
                if not isinstance(page, list):
                    status.degrade("partial", "lettura degli alert non riuscita")
                    break
                # baseurl is a plain prefix: "http://a.com" also matches "http://a.com.example.org"
                findings.extend(parse_zap_alerts([a for a in page if isinstance(a, dict) and _in_scope(str(a.get("url") or ""), u)], fallback_host=u))
                if len(page) < 500:
                    break
                start += 500
    finally:
        for action, value in saved.items():
            await call(f"/JSON/spider/action/{action}/", {"Boolean": value})
    if urls and not scanned and status.status != "failed":
        status.degrade("failed", "nessun URL analizzato dal daemon ZAP")
    return findings


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _zap_version_tuple(zap_dir: Path) -> Tuple[int, ...]:
    versions = [
        tuple(int(x) for x in m.group(1).split("."))
        for jar in zap_dir.glob("zap-*.jar") if (m := re.match(r"zap-(\d+\.\d+\.\d+)", jar.name))
    ]
    return max(versions, default=(0,))


def _zap_plan(urls: List[str], full: bool, report_dir: str) -> Dict[str, Any]:
    """Automation Framework plan (YAML accepts JSON). activeScan is present only in full mode."""
    jobs: List[Dict[str, Any]] = [{"type": "passiveScan-config", "parameters": {"maxAlertsPerRule": 10, "scanOnlyInScope": True}}]
    for u in urls:
        jobs.append({"type": "spider", "parameters": {
            "context": "target", "url": u, "maxDuration": 3, "maxDepth": 6, "maxChildren": 25, "threadCount": 4,
            # Submitting forms creates data on the target: only when the user asked for an active scan
            "postForm": full, "processForm": full,
        }})
    jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": 5}})
    if full:
        jobs.append({"type": "activeScan", "parameters": {
            "context": "target", "maxRuleDurationInMins": 2, "maxScanDurationInMins": min(60, 10 * len(urls)), "maxAlertsPerRule": 10,
        }})
        jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": 3}})
    jobs.append({"type": "report", "parameters": {
        "template": "traditional-xml", "reportDir": report_dir, "reportFile": "report", "displayReport": False,
    }})
    roots = []
    for u in urls:
        parts = urllib.parse.urlsplit(u)
        roots.append(f"{parts.scheme}://{parts.netloc}")
    return {
        "env": {
            "contexts": [{
                "name": "target",
                "urls": list(dict.fromkeys(urls)),
                "includePaths": [f"{re.escape(r)}(?:[/?#].*)?" for r in dict.fromkeys(roots)],
            }],
            "parameters": {"failOnError": False, "failOnWarning": False, "progressToStdout": True},
        },
        "jobs": jobs,
    }


def _zap_proxy_config(proxy_url: str, zap_dir: Path) -> str:
    """Properties for -configfile. Raises if this ZAP would ignore them and connect directly."""
    if _zap_version_tuple(zap_dir) < (2, 12):
        raise ValueError("versione di ZAP sconosciuta o precedente alla 2.12: impostazioni proxy non garantite")
    parsed = urllib.parse.urlparse(proxy_url)
    scheme = parsed.scheme.lower()
    if scheme == "https":
        raise ValueError("ZAP non supporta proxy raggiunti via HTTPS")
    base = "network.connection.socksProxy" if scheme.startswith("socks5") else "network.connection.httpProxy"
    props = {"enabled": "true", "host": parsed.hostname or "", "port": str(parsed.port)}
    if scheme.startswith("socks5"):
        props.update({"version": "5", "dns": "true"})
    if parsed.username is not None:
        props["username"] = urllib.parse.unquote(parsed.username)
        props["password"] = urllib.parse.unquote(parsed.password or "")
        if not scheme.startswith("socks5"):
            props["authEnabled"] = "true"

    def escape(value: str) -> str:  # java.util.Properties
        return "".join(f"\\{c}" if c in "\\:=#! " else c for c in value)

    return "".join(f"{base}.{k}={escape(v)}\n" for k, v in props.items())


async def _run_zap_cli_scan(
    zap_bin: str,
    urls: List[str],
    log: Callable[[str, str], None],
    proxy_url: Optional[str] = None,
    zap_mode: str = "baseline",
    should_stop: Optional[Callable[[], bool]] = None,
    status: Optional[EngineStatus] = None,
) -> List[Dict[str, Any]]:
    status = status if status is not None else EngineStatus()
    zap_dir = Path(zap_bin).resolve().parent
    zap_jars = sorted(zap_dir.glob("zap-*.jar"), reverse=True)
    java_bin = _find_java_bin(17)
    full = zap_mode == "full"

    env = os.environ.copy()
    if java_bin:
        env["JAVA_HOME"] = str(Path(java_bin).resolve().parent.parent)
        env["PATH"] = str(Path(java_bin).resolve().parent) + os.pathsep + env.get("PATH", "")

    validated_proxy = validate_proxy_url(proxy_url) if proxy_url else None
    if proxy_url and not validated_proxy:
        raise ValueError("Proxy non valido: scansione ZAP bloccata per prevenire IP leak.")

    # A home of its own per run: ZAP locks its home, so two scans sharing one would fail, and proxy settings would stick
    with tempfile.TemporaryDirectory(prefix="urielscan_zap_", ignore_cleanup_errors=True) as tmp:
        plan_file = Path(tmp) / "plan.yaml"
        plan_file.write_text(json.dumps(_zap_plan(urls, full, tmp), indent=1), encoding="utf-8")
        launcher = [java_bin, "-Xmx1g", "-jar", str(zap_jars[0])] if zap_jars and java_bin else [zap_bin]
        # ZAP opens a local proxy even in -cmd mode and quits if its port (8080) is taken
        cmd = [*launcher, "-cmd", "-silent", "-host", "127.0.0.1", "-port", str(_free_local_port()), "-dir", str(Path(tmp) / "home")]
        if validated_proxy:
            try:
                props = _zap_proxy_config(validated_proxy, zap_dir)
            except ValueError as exc:
                log("WARN", f"[OWASP ZAP CLI] Scansione saltata per prevenire IP leak: {exc}")
                status.degrade("skipped", str(exc))
                return []
            props_file = Path(tmp) / "proxy.properties"
            props_file.write_text(props, encoding="latin-1", errors="replace")
            cmd += ["-configfile", str(props_file)]
            log("INFO", f"[OWASP ZAP CLI] Outbound proxy attivo ({validated_proxy.split('@')[-1]}).")
        cmd += ["-autorun", str(plan_file)]

        kind = "attiva (full)" if full else "passiva (baseline)"
        log("INFO", f"[OWASP ZAP CLI] Scansione {kind} su {len(urls)} URL...")
        timeout = 420.0 + len(urls) * (200.0 + (600.0 if full else 0.0))
        timeout = min(timeout * (2 if validated_proxy else 1), 3 * 3600.0)
        try:
            res = await run_process(cmd, timeout=timeout, should_stop=should_stop, env=env, cwd=str(zap_dir))
        except OSError as exc:
            log("ERROR", f"[OWASP ZAP CLI] Avvio non riuscito: {exc}")
            status.degrade("failed", f"avvio non riuscito: {exc}")
            return []

        findings: List[Dict[str, Any]] = []
        report = next(iter(Path(tmp).glob("report*.xml")), None)
        if report:
            findings = parse_zap_xml(report.read_text(encoding="utf-8", errors="replace"), fallback_host=urls[0])
        if res.stopped:
            status.degrade("partial", "interrotto dall'utente")
        elif res.timed_out:
            log("WARN", f"[OWASP ZAP CLI] Timeout ({int(timeout)}s): processo terminato.")
            status.degrade("partial" if report else "failed", f"timeout dopo {int(timeout)}s")
        elif not report:
            tail = (res.text.strip().splitlines() or [""])[-1] or res.error_tail(300)
            log("ERROR", f"[OWASP ZAP CLI] Nessun report prodotto (codice {res.returncode}): {tail[:300]}")
            status.degrade("failed", f"nessun report prodotto: {tail[:200]}")
        else:
            problems = [ln.strip() for ln in res.text.splitlines() if re.search(r"Job .*(?:error|failed)|Automation plan failures", ln, re.IGNORECASE)]
            if problems:
                log("WARN", f"[OWASP ZAP CLI] {'; '.join(problems)[:400]}")
                status.degrade("partial", problems[0][:200])
        return findings


async def _ensure_portable_jre() -> Optional[str]:
    existing = _find_java_bin(17)
    if existing:
        return existing

    os_map = {"windows": "windows", "linux": "linux", "darwin": "mac"}
    arch_map = {"x86_64": "x64", "amd64": "x64", "arm64": "aarch64", "aarch64": "aarch64"}
    target_os = os_map.get(platform.system().lower(), "linux")
    target_arch = arch_map.get(platform.machine().lower(), "x64")

    api_url = (
        f"https://api.adoptium.net/v3/assets/latest/17/hotspot"
        f"?architecture={target_arch}&image_type=jre&os={target_os}&vendor=eclipse"
    )
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        resp = await client.get(api_url, headers={"User-Agent": "UrielScan-Installer/1.0"})
        if resp.status_code != 200:
            return None
        assets = resp.json()
        if not assets or not isinstance(assets, list):
            return None
        pkg = (assets[0].get("binary") or {}).get("package") or {}
        dl_url = pkg.get("link")
        pkg_name = pkg.get("name") or f"temurin17_jre.{'zip' if target_os == 'windows' else 'tar.gz'}"
        if not dl_url:
            return None

    arch_path = BIN_DIR / Path(pkg_name).name
    jre_dir = BIN_DIR / "jre"
    checksum = str(pkg.get("checksum") or "")
    if not checksum:
        raise RuntimeError("No SHA-256 published for the Java runtime: automatic install refused.")
    await stream_download(dl_url, arch_path, timeout=300.0, expected_sha256=checksum)
    try:
        if pkg_name.lower().endswith(".zip"):
            safe_extract_zip(arch_path, jre_dir)
        else:
            safe_extract_tar(arch_path, jre_dir)
    finally:
        if arch_path.exists():
            arch_path.unlink(missing_ok=True)

    if platform.system() != "Windows":
        for jbin in jre_dir.glob("**/bin/*"):
            if jbin.is_file():
                try:
                    os.chmod(str(jbin), 0o755)
                except Exception:
                    pass

    return _find_java_bin(17)


async def install_zap() -> Dict[str, Any]:
    """Automatically downloads Eclipse Temurin JRE 17 and OWASP ZAP Crossplatform into bin/zap."""
    det = detect_zap()
    if det["installed"]:
        return {
            "success": True,
            "version": det["version"],
            "path": det["path"],
            "message": f"OWASP ZAP already installed: {det['path']} ({det['version']})",
        }

    try:
        java_bin = await _ensure_portable_jre()
        if not java_bin:
            return {
                "success": False,
                "version": "",
                "path": "",
                "message": "Java 17+ is required by OWASP ZAP and could not be downloaded: install it from your system packages, then retry.",
            }

        async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
            resp = await client.get(
                "https://api.github.com/repos/zaproxy/zaproxy/releases/latest",
                headers={"User-Agent": "UrielScan-Installer/1.0"},
            )
            if resp.status_code != 200:
                return {
                    "success": False,
                    "version": "",
                    "path": "",
                    "message": f"GitHub API error fetching OWASP ZAP release: HTTP {resp.status_code}",
                }
            release = resp.json()
            tag = release.get("tag_name", "latest")
            assets = release.get("assets", []) or []
            dl_url = None
            dl_sha256 = ""
            for asset in assets:
                name = str(asset.get("name", "")).lower()
                if "crossplatform" in name and name.endswith(".zip"):
                    dl_url = asset.get("browser_download_url")
                    dl_sha256 = github_asset_sha256(asset)
                    break
            if not dl_url:
                return {
                    "success": False,
                    "version": "",
                    "path": "",
                    "message": "OWASP ZAP Crossplatform ZIP asset not found in latest release.",
                }

        zap_zip = BIN_DIR / "zap_download.zip"
        zap_dir = BIN_DIR / "zap"
        await stream_download(dl_url, zap_zip, timeout=360.0, expected_sha256=dl_sha256)
        try:
            safe_extract_zip(zap_zip, zap_dir)
        finally:
            if zap_zip.exists():
                zap_zip.unlink(missing_ok=True)

        if platform.system() != "Windows":
            for sh_file in zap_dir.glob("**/zap.sh"):
                if sh_file.is_file():
                    os.chmod(str(sh_file), 0o755)

        det = detect_zap()
        if det["installed"]:
            return {
                "success": True,
                "version": det["version"],
                "path": det["path"],
                "message": f"OWASP ZAP {tag} installed in {det['path']} (with JRE 17).",
            }
        return {
            "success": False,
            "version": "",
            "path": "",
            "message": "OWASP ZAP extraction completed but CLI binary was not detected.",
        }
    except Exception as exc:
        return {
            "success": False,
            "version": "",
            "path": "",
            "message": f"OWASP ZAP installation failed: {exc}",
        }


async def run_zap_scan(
    targets: str,
    zap_mode: str = "baseline",
    log_callback: Optional[Callable[[str, str], Any]] = None,
    proxy_url: Optional[str] = None,
    should_stop: Optional[Callable[[], bool]] = None,
    status: Optional[EngineStatus] = None,
) -> List[Dict[str, Any]]:
    """Baseline = crawl links and look at the answers, never attack. Only zap_mode "full" sends attack payloads."""
    status = status if status is not None else EngineStatus()

    def log(level: str, msg: str):
        if log_callback:
            try:
                log_callback(level, msg)
            except Exception:
                pass

    det = detect_zap()
    if proxy_url and det["mode"] == "api":
        # The daemon has its own network settings: our proxy would not apply to it
        det = _detect_zap_cli()
        if not det["installed"]:
            log("WARN", "[OWASP ZAP] Daemon esterno non instradabile nel proxy e CLI assente: scansione saltata per prevenire IP leak.")
            status.degrade("skipped", "il daemon ZAP non può usare il proxy della scansione")
            return []
    if not det["installed"]:
        log("WARN", "OWASP ZAP non rilevato (né daemon API su porta 8080 né CLI locale): scansione ZAP saltata.")
        status.degrade("skipped", "OWASP ZAP non installato")
        return []

    urls = _format_web_urls(targets)
    if not urls:
        status.degrade("skipped", "nessun URL da analizzare")
        return []
    if len(urls) > _MAX_URLS:
        log("WARN", f"[OWASP ZAP] {len(urls)} URL: analizzati i primi {_MAX_URLS}.")
        status.degrade("partial", f"{len(urls) - _MAX_URLS} URL non analizzati")
        urls = urls[:_MAX_URLS]

    mode = "full" if zap_mode == "full" else "baseline"
    if det["mode"] == "api":
        api_key = os.getenv("URIELSCAN_ZAP_API_KEY", "").strip()
        findings = await _run_zap_api_scan(det["path"], api_key, urls, mode, log, should_stop=should_stop, status=status)
    else:
        findings = await _run_zap_cli_scan(
            det["path"], urls, log, proxy_url=proxy_url, zap_mode=mode, should_stop=should_stop, status=status,
        )
    status.findings += len(findings)
    log("INFO" if status.status == "ok" else "WARN", f"[OWASP ZAP] Terminato (esito: {status.status}): {len(findings)} alert.")
    return findings
