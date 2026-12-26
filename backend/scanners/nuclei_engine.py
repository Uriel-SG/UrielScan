import os
import re
import json
import shutil
import tempfile
import platform
import subprocess
import urllib.parse
from pathlib import Path
from typing import Dict, Any, List, Optional, Callable
import httpx

from backend.scanners.archive_utils import cached_probe, github_asset_sha256, safe_extract_zip, stream_download
from backend.scanners.common import EngineStatus, parse_targets, run_process
from backend.scanners.tor_engine import validate_proxy_url

BASE_DIR = Path(__file__).resolve().parent.parent.parent
BIN_DIR = BASE_DIR / "bin"
BIN_DIR.mkdir(parents=True, exist_ok=True)


def get_nuclei_bin_path() -> Optional[str]:
    # Check bin/ in workspace
    local_name = "nuclei.exe" if platform.system() == "Windows" else "nuclei"
    local_path = BIN_DIR / local_name
    if local_path.is_file():
        return str(local_path)

    # Check common Windows paths
    if platform.system() == "Windows":
        known = [r"C:\Nuclei\nuclei.exe", r"C:\Program Files\Nuclei\nuclei.exe"]
        for k in known:
            if os.path.isfile(k):
                return k

    # Check system PATH
    system_path = shutil.which("nuclei")
    if system_path:
        return system_path

    return None


def detect_nuclei() -> Dict[str, Any]:
    npath = get_nuclei_bin_path()
    if not npath:
        return {
            "installed": False,
            "version": "",
            "path": ""
        }

    def _ask_version() -> str:
        try:
            proc = subprocess.run([npath, "-version"], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return ""
        out = (proc.stdout or "") + (proc.stderr or "")
        m = re.search(r"v([0-9]+\.[0-9\.]+)", out)
        return f"v{m.group(1)}" if m else (out.splitlines()[0] if out.splitlines() else "")

    version = cached_probe("nuclei", npath, _ask_version) or "Available"

    return {
        "installed": True,
        "version": version,
        "path": npath
    }


async def install_nuclei() -> Dict[str, Any]:
    os_name = platform.system().lower()
    machine = platform.machine().lower()

    os_map = {
        "windows": "windows",
        "linux": "linux",
        "darwin": "macos"
    }
    arch_map = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "arm64": "arm64",
        "aarch64": "arm64"
    }

    target_os = os_map.get(os_name, "windows")
    target_arch = arch_map.get(machine, "amd64")

    # If already installed, verify
    det = detect_nuclei()
    if det["installed"]:
        return {
            "success": True,
            "version": det["version"],
            "path": det["path"],
            "message": f"Nuclei è già installato nel sistema: {det['path']} ({det['version']})"
        }

    # Fetch release from GitHub API
    api_url = "https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"
    try:
        async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
            resp = await client.get(api_url, headers={"User-Agent": "UrielScan-Installer"})
            if resp.status_code != 200:
                return {
                    "success": False,
                    "version": "",
                    "path": "",
                    "message": f"Impossibile contattare GitHub API: HTTP {resp.status_code}"
                }

            release_data = resp.json()
            tag = release_data.get("tag_name", "latest")
            assets = release_data.get("assets", [])

            # Find matching zip asset
            asset_download_url = None
            asset_sha256 = ""
            for asset in assets:
                name = asset.get("name", "").lower()
                if target_os in name and target_arch in name and name.endswith(".zip"):
                    asset_download_url = asset.get("browser_download_url")
                    asset_sha256 = github_asset_sha256(asset)
                    break

            if not asset_download_url:
                return {
                    "success": False,
                    "version": "",
                    "path": "",
                    "message": f"Nessun asset compatibile trovato per {target_os}_{target_arch}."
                }

            # Download & safely extract zip
            zip_temp = BIN_DIR / "nuclei_download.zip"
            await stream_download(asset_download_url, zip_temp, timeout=180.0, expected_sha256=asset_sha256)
            try:
                safe_extract_zip(zip_temp, BIN_DIR)
            finally:
                if zip_temp.exists():
                    zip_temp.unlink(missing_ok=True)

            binary_name = "nuclei.exe" if platform.system() == "Windows" else "nuclei"
            bin_final = BIN_DIR / binary_name
            if not bin_final.exists():
                return {
                    "success": False,
                    "version": "",
                    "path": "",
                    "message": "Estrazione completata ma il binario nuclei non è stato trovato nella directory bin/."
                }

            if platform.system() != "Windows":
                os.chmod(str(bin_final), 0o755)

            new_det = detect_nuclei()
            return {
                "success": True,
                "version": new_det["version"],
                "path": str(bin_final),
                "message": f"Nuclei {tag} installato con successo in {bin_final}"
            }
    except Exception as e:
        return {
            "success": False,
            "version": "",
            "path": "",
            "message": f"Eccezione durante l'installazione di Nuclei: {str(e)}"
        }


_SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
_DEFAULT_CVSS = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5}
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,60}$")


def _as_list(value: Any) -> List[str]:
    items = value.split(",") if isinstance(value, str) else list(value or [])
    return [str(v).strip() for v in items if str(v).strip()]


def _parse_nuclei_line(line: str) -> Optional[Dict[str, Any]]:
    """One JSONL result -> finding. None for anything that is not a result."""
    try:
        item = json.loads(line)
    except ValueError:
        return None
    if not isinstance(item, dict) or not (item.get("template-id") or item.get("info")):
        return None
    info = item.get("info") or {}
    classification = info.get("classification") or {}

    template_id = str(item.get("template-id") or "")
    severity = str(info.get("severity") or "info").lower()
    severity = severity if severity in _DEFAULT_CVSS else "info"

    def joined(key: str) -> str:
        val = classification.get(key) or []
        return ", ".join(str(v).upper() for v in val) if isinstance(val, list) else str(val).upper()

    try:
        cvss = float(classification.get("cvss-score") or 0.0)
    except (TypeError, ValueError):
        cvss = 0.0
    cvss = cvss or _DEFAULT_CVSS.get(severity, 0.0)

    matched_at = str(item.get("matched-at") or item.get("url") or "")
    source = matched_at or str(item.get("host") or "")
    host, port = str(item.get("host") or source), 0
    try:
        parsed = urllib.parse.urlsplit(source if "://" in source else f"//{source}")
        host = parsed.hostname or host
        port = parsed.port or {"https": 443, "http": 80}.get(parsed.scheme, 0)
    except ValueError:
        pass
    if str(item.get("port") or "").isdigit():
        port = int(item["port"])

    evidence = f"Matched at: {matched_at}\nTemplate: {template_id}"
    if item.get("matcher-name"):
        evidence += f"\nMatcher: {item['matcher-name']}"
    if item.get("extracted-results"):
        evidence += f"\nExtracted: {item['extracted-results']}"
    if item.get("curl-command"):
        evidence += f"\nCurl Reproduction:\n{item['curl-command']}"

    return {
        "host": host,
        "port": port,
        "protocol": "tcp",
        "service": "https" if matched_at.startswith("https://") else ("http" if matched_at.startswith("http://") else str(item.get("type") or "")),
        "title": f"[Nuclei] {info.get('name') or template_id}",
        "severity": severity,
        "cvss": cvss,
        "cve_ids": joined("cve-id"),
        "cwe_id": joined("cwe-id"),
        "source_engine": "nuclei",
        "description": info.get("description") or f"Il template Nuclei {template_id} ha dato esito positivo.",
        "evidence": evidence[:4000],
        "remediation": info.get("remediation") or "Applicare gli aggiornamenti di sicurezza o disattivare la risorsa vulnerabile esposta.",
        "mitre_tactic": "Reconnaissance" if severity == "info" else "Initial Access",
        "mitre_technique": "T1592 - Gather Victim Host Information" if severity == "info" else "T1190 - Exploit Public-Facing Application",
        "ai_insight": f"Identificato tramite il template Nuclei {template_id}.",
    }


async def run_nuclei_scan(
    targets: str,
    severities: Optional[List[str]] = None,
    tags: Optional[List[str]] = None,
    log_callback: Optional[Callable[[str, str], Any]] = None,
    proxy_url: Optional[str] = None,
    should_stop: Optional[Callable[[], bool]] = None,
    status: Optional[EngineStatus] = None,
) -> List[Dict[str, Any]]:
    status = status if status is not None else EngineStatus()
    det = detect_nuclei()

    def log(level: str, msg: str):
        if log_callback:
            try:
                log_callback(level, msg)
            except Exception:
                pass

    if not det["installed"]:
        log("WARN", "Nuclei non è installato sul sistema: nessun template eseguito.")
        status.degrade("skipped", "Nuclei non installato")
        return []

    parsed, rejected = parse_targets(targets)
    if rejected:
        status.degrade("partial", f"{len(rejected)} target non validi")
    urls: List[str] = []
    for t in parsed:
        if t.is_group:
            status.degrade("partial", f"{t.raw}: Nuclei richiede URL o host, non reti")
        elif t.scheme:
            urls.append(t.raw)
        else:
            urls.extend(t.url(scheme) for scheme in ("https", "http"))
    urls = list(dict.fromkeys(urls))
    if not urls:
        status.degrade("skipped", "nessun URL da analizzare")
        return []

    chosen = [s for s in (x.lower() for x in _as_list(severities)) if s in _SEVERITIES] or ["critical", "high", "medium", "low"]
    tag_list = [t for t in _as_list(tags) if _TAG_RE.match(t)]

    findings: List[Dict[str, Any]] = []

    def on_line(line: str) -> None:
        if line.lstrip().startswith("{"):
            finding = _parse_nuclei_line(line)
            if finding:
                findings.append(finding)

    # Private folder: the target list and the proxy password must not be readable by other users or in "ps"
    with tempfile.TemporaryDirectory(prefix="urielscan_nuclei_") as tmp:
        list_file = Path(tmp) / "targets.txt"
        list_file.write_text("\n".join(urls) + "\n", encoding="utf-8")
        args = [
            det["path"], "-list", str(list_file), "-jsonl", "-nc",
            "-timeout", "15" if proxy_url else "7", "-retries", "2" if proxy_url else "1",
            "-severity", ",".join(chosen),
        ]
        if tag_list:
            args += ["-tags", ",".join(tag_list)]

        validated_proxy = validate_proxy_url(proxy_url) if proxy_url else None
        if proxy_url and not validated_proxy:
            raise ValueError("Proxy non valido: scansione Nuclei bloccata per prevenire IP leak.")
        if validated_proxy:
            # Nuclei wants socks5:// and lets the proxy resolve names, but only for HTTP templates: network, ssl, dns
            # and javascript ones resolve locally. Hence -type http, no out-of-band server and no update check.
            nuclei_proxy = re.sub(r"^socks5h://", "socks5://", validated_proxy, flags=re.IGNORECASE)
            config_file = Path(tmp) / "config.yaml"
            config_file.write_text(f"proxy:\n  - {json.dumps(nuclei_proxy)}\n", encoding="utf-8")
            args += ["-config", str(config_file), "-type", "http", "-ni", "-duc"]
            log("INFO", f"[Nuclei] Routing tramite proxy attivo ({nuclei_proxy.split('@')[-1]}): solo template HTTP, per evitare DNS leak.")

        log("INFO", f"Avvio scansione Nuclei su {len(urls)} URL target (severità: {', '.join(chosen)})...")
        timeout = min((1200.0 if validated_proxy else 900.0) + 180.0 * (len(urls) - 1), 3 * 3600.0)
        try:
            res = await run_process(args, timeout=timeout, should_stop=should_stop, on_line=on_line, max_output=1024 * 1024)
        except OSError as exc:
            log("ERROR", f"Errore durante l'esecuzione di Nuclei: {exc}")
            status.degrade("failed", f"avvio non riuscito: {exc}")
            return []

    status.findings += len(findings)
    if res.stopped:
        status.degrade("partial", "interrotto dall'utente")
    elif res.timed_out:
        log("ERROR", f"Timeout globale Nuclei raggiunto ({int(timeout)}s): conservati {len(findings)} risultati parziali.")
        status.degrade("partial", f"timeout dopo {int(timeout)}s, copertura incompleta")
    elif res.returncode != 0:
        tail = next((ln for ln in reversed(res.error_tail(2000).splitlines()) if "[FTL]" in ln or "[ERR]" in ln), res.error_tail(200))
        log("ERROR", f"Nuclei terminato con errore ({res.returncode}): {tail[:300]}")
        status.degrade("partial" if findings else "failed", tail[:200] or f"codice di uscita {res.returncode}")

    log("INFO" if status.status == "ok" else "WARN", f"Scansione Nuclei terminata (esito: {status.status}): {len(findings)} risultati.")
    return findings
