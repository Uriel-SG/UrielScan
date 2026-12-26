#!/usr/bin/env python3
"""
UrielScan Standalone Remote Probe Agent
======================================
100% Standalone, Zero-Dependency (Python 3.10+ Standard Library Only).
Connects to a UrielScan server via HTTPS/HTTP, reports heartbeat/capabilities,
pulls assigned jobs, executes native TCP/SSL/Web, Nmap and Nuclei scans,
streams progress, and uploads structured Purple Team results.
"""

import argparse
import ipaddress
import itertools
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    import certifi
except ImportError:
    certifi = None  # type: ignore

CFG_MARKER_START = b"URIELSCAN_PROBE_CFG_START:"
CFG_MARKER_END = b":URIELSCAN_PROBE_CFG_END"

_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_][A-Za-z0-9_-]{0,62})*$")
_NUCLEI_WORD_RE = re.compile(r"^[A-Za-z0-9_-]{1,60}$")
MAX_GROUP_HOSTS = 1024
MAX_LOG_LINES = 1000
NMAP_TIMEOUT = 3600
NUCLEI_TIMEOUT = 3600
ZAP_TIMEOUT = 1800
_ALLOWED_NMAP_FLAGS = {
    "-sV", "-sC", "-sT", "-Pn", "-P0", "-F", "-v", "-n", "--open",
    "--version-light", "-T0", "-T1", "-T2", "-T3", "-T4", "-T5"
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code} -> {newurl})", headers, fp)

VERSION = "1.1.0"

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445,
    135, 389, 636, 1433, 2375, 3306, 3389, 5432, 5900, 5985, 6379, 8000, 8080, 8443, 8888, 9200, 11211, 27017
]

WEB_PORTS = (80, 443, 8000, 8080, 8443, 8888)

PORT_SERVICE_MAP = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "microsoft-ds", 1433: "ms-sql-s",
    3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
    6379: "redis", 8080: "http-proxy", 8443: "https-alt",
    135: "msrpc", 389: "ldap", 636: "ldaps", 2375: "docker", 5900: "vnc", 5985: "winrm", 8000: "http-alt",
    8888: "http-alt", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb"
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def now_time_str() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


class ProbeHTTPError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class ProbeClient:
    def __init__(self, server_url: str, token: str, insecure: bool = False, ca_bundle: Optional[str] = None):
        self.server_url = server_url.rstrip("/")
        self.token = token
        self.insecure = insecure
        if insecure:
            self.ssl_context: Optional[ssl.SSLContext] = ssl._create_unverified_context()
        elif ca_bundle and os.path.exists(ca_bundle):
            self.ssl_context = ssl.create_default_context(cafile=ca_bundle)
        elif certifi is not None:
            self.ssl_context = ssl.create_default_context(cafile=certifi.where())
            self.ssl_context.load_default_certs()  # also trust the CAs installed by the company on this machine
        else:
            self.ssl_context = None

    def request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None, timeout: float = 15.0) -> Dict[str, Any]:
        url = f"{self.server_url}{path}"
        headers = {
            "User-Agent": f"UrielScan-Probe/{VERSION}",
            "X-Agent-Token": self.token,
            "Accept": "application/json"
        }
        data_bytes = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data_bytes = json.dumps(payload).encode("utf-8")

        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
        handlers = [_NoRedirectHandler()]
        if self.ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self.ssl_context))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            raise ProbeHTTPError(e.code, f"HTTP {e.code} on {path}: {err_body[:300]}")
        except Exception as e:
            raise RuntimeError(f"Network error on {path}: {e}")

    @staticmethod
    def _detect_primary_ip(hostname: str) -> str:
        """Resolve the active LAN/Wi-Fi egress IP via OS routing table (avoids WSL/Hyper-V virtual NICs)."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("1.1.1.1", 80))
                ip_val = s.getsockname()[0]
                if ip_val and not ip_val.startswith("127."):
                    return ip_val
        except Exception:
            pass
        try:
            return socket.gethostbyname(hostname)
        except Exception:
            return "127.0.0.1"

    def heartbeat(self, engines: Dict[str, Any]) -> Dict[str, Any]:
        hostname = socket.gethostname()
        ip_addr = self._detect_primary_ip(hostname)

        os_info = f"{platform.system()} {platform.release()} ({platform.machine()})"
        payload = {
            "hostname": hostname,
            "ip_address": ip_addr,
            "os_info": os_info,
            "engines": engines,
            "version": VERSION
        }
        return self.request("POST", "/api/agent/heartbeat", payload=payload)

    def get_next_job(self) -> Optional[Dict[str, Any]]:
        resp = self.request("GET", "/api/agent/jobs/next")
        return resp.get("job")

    def update_progress(self, scan_id: int, progress: int, current_task: str, logs: List[Dict[str, Any]]) -> bool:
        """Returns True if scan should STOP, else False."""
        payload = {
            "progress": progress,
            "current_task": current_task,
            "logs": logs
        }
        resp = self.request("POST", f"/api/agent/jobs/{scan_id}/progress", payload=payload)
        return bool(resp.get("stop", False))

    def upload_results(self, scan_id: int, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Results of a long scan must survive a short network outage: retry for about ten minutes."""
        for wait in (5, 15, 30, 60, 120, 180, 180, 0):
            try:
                return self.request("POST", f"/api/agent/jobs/{scan_id}/results", payload=payload, timeout=120.0)
            except ProbeHTTPError as exc:
                if exc.status < 500 and exc.status != 429:
                    raise
                error: Exception = exc
            except RuntimeError as exc:
                error = exc
            if not wait:
                raise error
            print(f"[JOB #{scan_id}] Invio risultati non riuscito, nuovo tentativo tra {wait}s: {error}")
            time.sleep(wait)
        raise RuntimeError("unreachable")


def _find_zap_bin() -> Optional[str]:
    for name in ("zap.bat", "zap.sh", "zaproxy", "zap"):
        p = shutil.which(name)
        if p:
            return p
    return None


def detect_local_engines() -> Dict[str, Any]:
    nmap_path = shutil.which("nmap")
    nuclei_path = shutil.which("nuclei")
    zap_path = _find_zap_bin()
    return {
        "native": {"installed": True, "version": VERSION},
        "nmap": {"installed": bool(nmap_path), "path": nmap_path or ""},
        "nuclei": {"installed": bool(nuclei_path), "path": nuclei_path or ""},
        "zap": {"installed": bool(zap_path), "path": zap_path or ""}
    }


# ==========================================
# NATIVE PROBE MODULES
# ==========================================

_BANNER_REQUESTS = {
    6379: b"PING\r\nINFO server\r\n",
    11211: b"version\r\n",
    2375: b"GET /version HTTP/1.0\r\n\r\n",
    9200: b"GET / HTTP/1.0\r\n\r\n",
}
_SERVER_SPEAKS_FIRST = (21, 22, 23, 25, 110, 143, 3306, 5900)


def probe_tcp_port(host: str, port: int, timeout: float = 1.5) -> Tuple[bool, str]:
    """TCP connect plus a harmless banner read. Returns (open, banner)."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return False, ""
    banner = b""
    try:
        with sock:
            if port in _BANNER_REQUESTS:
                sock.sendall(_BANNER_REQUESTS[port])
            elif port not in _SERVER_SPEAKS_FIRST:
                return True, ""
            banner = sock.recv(1024)
    except OSError:
        pass
    return True, "".join(c if c.isprintable() or c in "\r\n\t" else "." for c in banner.decode("utf-8", errors="replace")).strip()


def generate_native_port_finding(host: str, port: int, banner: str, service: str) -> Dict[str, Any]:
    b_ev = f"\nPorta {port}/TCP aperta su {host}.\nBanner: {banner}" if banner else f"\nPorta {port}/TCP aperta su {host}."

    if port == 23:
        return {
            "host": host, "port": port, "protocol": "tcp", "service": "telnet",
            "title": "Protocollo Telnet Esposto Senza Crittografia (Porta 23)",
            "severity": "high", "cvss": 8.5, "cve_ids": "", "cwe_id": "CWE-319",
            "source_engine": "native_probe",
            "description": "Il servizio Telnet trasmette credenziali amministrative e sessioni in chiaro sulla rete senza crittografia.",
            "evidence": b_ev,
            "remediation": "Disattivare immediatamente Telnet e sostituirlo con SSH v2 cifrato.",
            "mitre_tactic": "Initial Access", "mitre_technique": "T1078 - Valid Accounts"
        }
    elif port == 6379:
        is_unauth = "+PONG" in banner or "redis_version" in banner
        return {
            "host": host, "port": port, "protocol": "tcp", "service": "redis",
            "title": "Database Redis Esposto Senza Autenticazione" if is_unauth else "Database Redis Esposto (Porta 6379)",
            "severity": "critical" if is_unauth else "medium",
            "cvss": 9.8 if is_unauth else 5.3,
            "cve_ids": "", "cwe_id": "CWE-306" if is_unauth else "CWE-668",
            "source_engine": "native_probe",
            "description": (
                "L'istanza Redis risponde ai comandi senza autenticazione: chiunque la raggiunga può leggere e modificare i dati."
                if is_unauth else
                "Il servizio Redis è raggiungibile dalla rete e richiede autenticazione o non ha risposto al controllo."
            ),
            "evidence": b_ev,
            "remediation": "Abilitare requirepass nel file redis.conf ed eseguire il bind esclusivamente su localhost.",
            "mitre_tactic": "Credential Access", "mitre_technique": "T1552 - Unsecured Credentials"
        }
    elif (port == 2375 and "ApiVersion" in banner) or (port == 9200 and "cluster_name" in banner) or (port == 11211 and banner.startswith("VERSION")):
        name, sev, cvss = {
            2375: ("API Docker", "critical", 9.8), 9200: ("Elasticsearch", "high", 8.6), 11211: ("Memcached", "high", 7.5)
        }[port]
        return {
            "host": host, "port": port, "protocol": "tcp", "service": service,
            "title": f"{name} Accessibile Senza Autenticazione (Porta {port})",
            "severity": sev, "cvss": cvss, "cve_ids": "", "cwe_id": "CWE-306",
            "source_engine": "native_probe",
            "description": f"Il servizio {name} ha risposto a una richiesta di sola lettura senza chiedere credenziali.",
            "evidence": b_ev,
            "remediation": "Limitare il servizio a localhost o alla rete di gestione e abilitare l'autenticazione.",
            "mitre_tactic": "Initial Access", "mitre_technique": "T1190 - Exploit Public-Facing Application"
        }
    elif port == 21:
        return {
            "host": host, "port": port, "protocol": "tcp", "service": "ftp",
            "title": "Servizio FTP Esposto in Chiaro (Porta 21)",
            "severity": "medium", "cvss": 5.9, "cwe_id": "CWE-319",
            "source_engine": "native_probe",
            "description": "Il servizio FTP accetta connessioni sulla porta standard 21. Se privo di TLS, trasferisce credenziali in chiaro.",
            "evidence": b_ev,
            "remediation": "Disabilitare FTP non cifrato e migrare a SFTP o FTPS.",
            "mitre_tactic": "Initial Access", "mitre_technique": "T1078 - Valid Accounts"
        }
    elif port == 445:
        return {
            "host": host, "port": port, "protocol": "tcp", "service": "microsoft-ds",
            "title": "Servizio SMB Microsoft-DS (Porta 445) Rilevato",
            "severity": "medium", "cvss": 5.3, "cwe_id": "CWE-668",
            "source_engine": "native_probe",
            "description": "Protocollo SMB attivo su porta 445. Rischio di attacchi NTLM Relay ed exploit remoti se privo di firma obbligatoria.",
            "evidence": b_ev,
            "remediation": "Filtrare la porta 445 a livello perimetrale e abilitare SMB Signing obbligatorio sui server Windows.",
            "mitre_tactic": "Lateral Movement", "mitre_technique": "T1021.002 - SMB/Windows Admin Shares"
        }
    elif port in (3306, 5432, 1433):
        db_map = {3306: "MySQL", 5432: "PostgreSQL", 1433: "Microsoft SQL Server"}
        db_name = db_map.get(port, "Database")
        return {
            "host": host, "port": port, "protocol": "tcp", "service": service,
            "title": f"Database {db_name} Esposto sulla Rete (Porta {port})",
            "severity": "medium", "cvss": 5.3, "cwe_id": "CWE-668",
            "source_engine": "native_probe",
            "description": f"Il server di database {db_name} è direttamente accessibile sulla porta {port}/TCP.",
            "evidence": b_ev,
            "remediation": f"Isolare il database {db_name} e limitare l'accesso ai soli host applicativi autorizzati.",
            "mitre_tactic": "Initial Access", "mitre_technique": "T1190 - Exploit Public-Facing Application"
        }
    elif port == 3389:
        return {
            "host": host, "port": port, "protocol": "tcp", "service": "ms-wbt-server",
            "title": "Servizio Desktop Remoto (RDP Porta 3389) Esposto",
            "severity": "low", "cvss": 3.7, "cwe_id": "CWE-200",
            "source_engine": "native_probe",
            "description": "Porta RDP 3389 aperta sul sistema. Esposta a tentativi di brute-force.",
            "evidence": b_ev,
            "remediation": "Isolare RDP dietro un Gateway VPN con MFA e abilitare Network Level Authentication (NLA).",
            "mitre_tactic": "Initial Access", "mitre_technique": "T1078 - Valid Accounts"
        }
    elif port == 22:
        return {
            "host": host, "port": port, "protocol": "tcp", "service": "ssh",
            "title": "Servizio SSH Attivo sulla Porta 22",
            "severity": "low", "cvss": 3.7, "cwe_id": "CWE-200",
            "source_engine": "native_probe",
            "description": "Demone SSH raggiungibile su porta 22/TCP.",
            "evidence": b_ev,
            "remediation": "Disabilitare l'autenticazione password per SSH e utilizzare chiavi asimmetriche con fail2ban.",
            "mitre_tactic": "Initial Access", "mitre_technique": "T1078 - Valid Accounts"
        }
    elif port in WEB_PORTS:
        return {
            "host": host, "port": port, "protocol": "tcp", "service": service,
            "title": f"Superficie Web Attiva: Porta {port}/TCP ({service})",
            "severity": "info", "cvss": 0.0, "cwe_id": "CWE-200",
            "source_engine": "native_probe",
            "description": f"Servizio web attivo su porta {port}/TCP.",
            "evidence": b_ev,
            "remediation": "Mantenere aggiornato il server web e verificare gli header di protezione OWASP.",
            "mitre_tactic": "Discovery", "mitre_technique": "T1046 - Network Service Discovery"
        }
    else:
        return {
            "host": host, "port": port, "protocol": "tcp", "service": service,
            "title": f"Porta Aperta Rilevata: {port}/TCP ({service})",
            "severity": "info", "cvss": 0.0, "cwe_id": "CWE-200",
            "source_engine": "native_probe",
            "description": f"La porta {port}/TCP ({service}) risulta aperta ed accetta connessioni.",
            "evidence": b_ev,
            "remediation": "Verificare la necessità del servizio e filtrarlo se non essenziale.",
            "mitre_tactic": "Discovery", "mitre_technique": "T1046 - Network Service Discovery"
        }


def _tls_connect(host: str, port: int, context: ssl.SSLContext, timeout: float) -> Tuple[Optional[bytes], str]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cipher = tls.cipher()
            return tls.getpeercert(binary_form=True), cipher[0] if cipher else "N/A"


def speaks_tls(host: str, port: int, timeout: float = 4.0) -> bool:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        pass
    try:
        _tls_connect(host, port, ctx, timeout)
        return True
    except (OSError, ValueError):
        return False


def inspect_ssl(host: str, port: int = 443, timeout: float = 4.0) -> List[Dict[str, Any]]:
    """Deprecated protocol versions (one handshake each) and certificate validity."""
    findings: List[Dict[str, Any]] = []
    base = {"host": host, "port": port, "protocol": "tcp", "service": "https", "source_engine": "native_probe",
            "mitre_tactic": "Credential Access", "mitre_technique": "T1557 - Adversary-in-the-Middle"}

    accepted = []
    for name, version in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            # The defaults of Python and OpenSSL refuse these versions: allow exactly the one under test
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = version
            ctx.maximum_version = version
            accepted.append((name, _tls_connect(host, port, ctx, timeout)[1]))
        except (OSError, ValueError):
            continue
    if accepted:
        names = ", ".join(n for n, _ in accepted)
        findings.append({
            **base,
            "title": f"Protocollo Crittografico Deprecato Abilitato ({names})",
            "severity": "medium", "cvss": 5.9, "cwe_id": "CWE-326",
            "description": f"Il server accetta versioni TLS deprecate ({names}), vietate dagli standard attuali.",
            "evidence": "\n".join(f"Handshake {n} accettato, cipher {c}" for n, c in accepted),
            "remediation": "Disabilitare versioni SSL/TLS inferiori a TLSv1.2 sul server.",
        })

    try:
        _tls_connect(host, port, ssl.create_default_context(), timeout)
    except ssl.SSLCertVerificationError as exc:
        reason = exc.verify_message or str(exc)
        expired = "expired" in reason.lower()
        findings.append({
            **base,
            "title": "Certificato TLS Scaduto" if expired else "Certificato TLS Non Verificabile",
            "severity": "medium" if expired else "low",
            "cvss": 5.3 if expired else 3.7,
            "cwe_id": "CWE-298" if expired else "CWE-295",
            "description": "Il certificato presentato non supera la verifica: gli utenti ricevono avvisi e imparano a ignorarli.",
            "evidence": f"{host}:{port} - {reason}",
            "remediation": "Installare un certificato valido, emesso da una CA riconosciuta (anche interna) per il nome corretto.",
        })
    except (OSError, ValueError):
        pass
    return findings


class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """Stay on the host in scope: a redirect must not send the probe to other systems."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).hostname != urllib.parse.urlsplit(req.full_url).hostname:
            raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def inspect_http_headers(host: str, port: int, tls: bool, timeout: float = 5.0) -> List[Dict[str, Any]]:
    findings = []
    scheme = "https" if tls else "http"
    url = f"{scheme}://{_url_host(host)}:{port}/"
    headers = {"User-Agent": f"UrielScan-RemoteProbe/{VERSION}"}
    req = urllib.request.Request(url, headers=headers)
    # The target's certificate is judged by inspect_ssl; here only the headers matter
    opener = urllib.request.build_opener(
        _SameHostRedirects(), urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl._create_unverified_context())
    )

    resp_headers: Dict[str, str] = {}
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as he:
        resp_headers = {k.lower(): v for k, v in he.headers.items()}
    except Exception:
        return findings

    missing = []
    if "content-security-policy" not in resp_headers:
        missing.append("Content-Security-Policy")
    if scheme == "https" and "strict-transport-security" not in resp_headers:
        missing.append("Strict-Transport-Security (HSTS)")
    if "x-frame-options" not in resp_headers and "frame-ancestors" not in resp_headers.get("content-security-policy", ""):
        missing.append("X-Frame-Options")
    if "x-content-type-options" not in resp_headers:
        missing.append("X-Content-Type-Options")

    if missing:
        findings.append({
            "host": host,
            "port": port,
            "protocol": "tcp",
            "service": scheme,
            "title": f"Mancanza di Header di Sicurezza HTTP ({len(missing)} assenti)",
            "severity": "low",
            "cvss": 3.7,
            "cwe_id": "CWE-693",
            "source_engine": "native_probe",
            "description": "L'applicazione web non implementa header protettivi standard raccomandati da OWASP.",
            "evidence": f"URL: {url}\nHeader di sicurezza assenti: {', '.join(missing)}",
            "remediation": "Configurare il web server per includere HSTS, CSP, X-Frame-Options e X-Content-Type-Options.",
            "mitre_tactic": "Initial Access",
            "mitre_technique": "T1189 - Drive-by Compromise"
        })

    server_h = resp_headers.get("server", "")
    powered_h = resp_headers.get("x-powered-by", "")
    disclosed = []
    if server_h and any(c.isdigit() for c in server_h):
        disclosed.append(f"Server: {server_h}")
    if powered_h:
        disclosed.append(f"X-Powered-By: {powered_h}")

    if disclosed:
        findings.append({
            "host": host,
            "port": port,
            "protocol": "tcp",
            "service": scheme,
            "title": "Information Disclosure: Versioni Software Rivelate negli Header",
            "severity": "low",
            "cvss": 3.7,
            "cwe_id": "CWE-200",
            "source_engine": "native_probe",
            "description": "Gli header di risposta rivelano nomi e versioni del software applicativo.",
            "evidence": "\n".join(disclosed),
            "remediation": "Disattivare l'emissione dei dettagli software negli header HTTP di risposta.",
            "mitre_tactic": "Reconnaissance",
            "mitre_technique": "T1592 - Gather Victim Host Information"
        })

    return findings


# ==========================================
# TARGETS & CHILD PROCESSES
# ==========================================

class ProbeTarget:
    """One entry of the target list: a host (with optional port and scheme) or a network."""

    def __init__(self, raw: str):
        text = re.split(r"[?#]", raw.strip(), maxsplit=1)[0]
        self.scheme: Optional[str] = None
        self.port: Optional[int] = None
        self.network: Any = None
        if "://" in text:
            parts = urllib.parse.urlsplit(text)
            if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
                raise ValueError("unsupported URL")
            self.scheme, self.host, self.port = parts.scheme.lower(), parts.hostname, parts.port
        elif "/" in text and text.rsplit("/", 1)[1].isdigit():
            self.network = ipaddress.ip_network(text, strict=False)
            self.host = str(self.network)
            return
        elif text.startswith("["):
            self.host, _, rest = text[1:].partition("]")
            self.port = int(rest[1:]) if rest.startswith(":") else None
        else:
            self.host = text.split("/", 1)[0]
            if self.host.count(":") == 1:
                self.host, _, port = self.host.partition(":")
                self.port = int(port)
        if self.port is not None and not 1 <= self.port <= 65535:
            raise ValueError("invalid port")
        try:
            self.host = str(ipaddress.ip_address(self.host))
        except ValueError:
            if not _HOST_RE.match(self.host) or re.fullmatch(r"[\d.]+", self.host):
                raise ValueError("invalid host") from None


def _url_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def parse_targets(text: str) -> Tuple[List[ProbeTarget], List[str]]:
    """Returns (valid targets, rejected entries)."""
    good: Dict[Tuple[Any, ...], ProbeTarget] = {}
    bad: List[str] = []
    for entry in re.split(r"[\s,;]+", text or ""):
        if not entry:
            continue
        try:
            target = ProbeTarget(entry)
        except ValueError:
            bad.append(entry[:80])
            continue
        good.setdefault((target.host, target.port, target.scheme), target)
    return list(good.values()), bad


class ScanStopped(Exception):
    """The operator pressed Stop on the server."""


def run_tool(
    cmd: List[str], timeout: float, stop: threading.Event, on_line: Optional[Callable[[str], None]] = None
) -> Tuple[Optional[int], str]:
    """Run a scanner and always reap it with its children. Returns (exit code or None on timeout, stderr tail).

    Output goes line by line to on_line, so what was found before a timeout is kept.
    """
    options: Dict[str, Any] = (
        {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {"start_new_session": True}
    )
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace", **options,
    )
    stderr_tail: List[str] = []

    def read_stdout() -> None:
        for line in proc.stdout:
            if on_line:
                on_line(line.rstrip("\r\n"))

    def read_stderr() -> None:
        for line in proc.stderr:
            stderr_tail.append(line.rstrip())
            del stderr_tail[:-20]

    readers = [threading.Thread(target=t, daemon=True) for t in (read_stdout, read_stderr)]
    for t in readers:
        t.start()
    deadline = time.monotonic() + timeout
    timed_out = False
    try:
        while proc.poll() is None:
            if stop.wait(0.5):
                raise ScanStopped()
            if time.monotonic() > deadline:
                timed_out = True
                break
    finally:
        if proc.poll() is None:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, check=False)
            else:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
            proc.kill()
        proc.wait()
        for t in readers:
            t.join(timeout=5)
    return (None if timed_out else proc.returncode), "\n".join(stderr_tail)[-400:]


# ==========================================
# ENGINES
# Every engine returns (hosts, findings, outcome). outcome = {"status": ok|partial|failed|skipped, "reason": str}
# ==========================================

def _outcome(status: str = "ok", reason: str = "") -> Dict[str, Any]:
    return {"status": status, "reason": reason[:600]}


def _parse_ports(spec: Any) -> List[int]:
    """'22,80,8000-8010' -> list. Anything unreadable is ignored."""
    ports: List[int] = []
    items = spec if isinstance(spec, list) else re.split(r"[\s,]+", str(spec or ""))
    for item in items:
        match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", str(item).strip())
        if match:
            first, last = int(match[1]), int(match[2] or match[1])
            ports.extend(range(max(1, first), min(65535, last) + 1))
    return sorted(set(ports))


class Job:
    """State of the running scan, shared with the thread that talks to the server."""

    def __init__(self, scan_id: int):
        self.scan_id = scan_id
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.logs: List[Dict[str, Any]] = []
        self.sent = 0
        self.progress = 5
        self.task = "Inizializzazione scansione remota..."

    def log(self, msg: str, level: str = "INFO") -> None:
        with self.lock:
            if len(self.logs) < MAX_LOG_LINES:
                self.logs.append({"time": now_time_str(), "level": level, "msg": msg[:1000]})
        print(f"[JOB #{self.scan_id}] {level}: {msg}")

    def step(self, progress: int, task: str) -> None:
        self.progress, self.task = progress, task

    def report(self, client: ProbeClient) -> None:
        """Send progress and only the log lines the server has not seen yet."""
        with self.lock:
            fresh = self.logs[self.sent:]
        if client.update_progress(self.scan_id, self.progress, self.task, fresh):
            self.stop.set()
        self.sent += len(fresh)

    def check(self) -> None:
        if self.stop.is_set():
            raise ScanStopped()


def run_native(job: Job, targets: List[ProbeTarget], config: Dict[str, Any], net: bool, web: bool):
    findings: List[Dict[str, Any]] = []
    hosts: List[Dict[str, Any]] = []
    notes: List[str] = []
    custom_ports = _parse_ports(config.get("ports") or config.get("custom_ports"))
    ports = custom_ports or COMMON_PORTS

    addresses: Dict[str, List[int]] = {}
    with ThreadPoolExecutor(max_workers=64) as pool:
        for target in targets:
            job.check()
            if target.network is None:
                addresses.setdefault(target.host, [])
                if target.port:
                    addresses[target.host].append(target.port)
                continue
            candidates = [str(ip) for ip in itertools.islice(target.network.hosts(), MAX_GROUP_HOSTS)] or [str(target.network.network_address)]
            if target.network.num_addresses > MAX_GROUP_HOSTS + 2:
                notes.append(f"{target.host}: analizzati solo i primi {MAX_GROUP_HOSTS} indirizzi")
            quick = (80, 443, 445, 22, 135, 3389, 8080)
            alive = pool.map(lambda ip: any(probe_tcp_port(ip, p, timeout=0.5)[0] for p in quick if not job.stop.is_set()), candidates)
            for ip, up in zip(candidates, alive):
                if up:
                    addresses.setdefault(ip, [])

        for idx, (host, extra) in enumerate(addresses.items()):
            job.check()
            job.step(10 + int(35 * idx / max(1, len(addresses))), f"Scansione nativa {host}...")
            try:
                ip_addr = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
            except OSError:
                notes.append(f"{host}: nome non risolto")
                job.log(f"[Native Engine] {host}: nome non risolto.", "WARN")
                continue
            wanted = sorted(set(ports) | set(extra))
            results = pool.map(lambda p: (p, *(probe_tcp_port(ip_addr, p) if not job.stop.is_set() else (False, ""))), wanted)
            open_ports = []
            for port, is_open, banner in results:
                if not is_open:
                    continue
                service = PORT_SERVICE_MAP.get(port, f"port-{port}")
                open_ports.append({
                    "port": port, "protocol": "tcp", "service": service, "product": banner[:60] if banner else service,
                    "version": "", "state": "open", "banner": banner[:300],
                })
                if net:
                    findings.append(generate_native_port_finding(host, port, banner[:500], service))
            job.check()
            if open_ports:
                hosts.append({"ip": ip_addr, "hostname": host, "os": "", "ports": open_ports})
            if web:
                for port in [p["port"] for p in open_ports if p["port"] in WEB_PORTS or p["port"] in extra or p["port"] in custom_ports]:
                    tls = speaks_tls(host, port)
                    if tls:
                        findings.extend(inspect_ssl(host, port))
                    findings.extend(inspect_http_headers(host, port, tls))
    return hosts, findings, _outcome("partial" if notes else "ok", "; ".join(notes))


def _parse_nmap_xml(path: str, hosts: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> int:
    """Read complete <host> elements; a file cut short by a timeout still yields those. Returns hosts nmap gave up on."""
    gave_up = 0
    try:
        for _, el in ET.iterparse(path, events=("end",)):
            if el.tag != "host":
                continue
            if el.get("timedout") == "true":
                gave_up += 1
            status = el.find("status")
            addr = el.find("address")
            ip = addr.get("addr", "") if addr is not None else ""
            name = el.find("hostnames/hostname")
            hostname = (name.get("name") if name is not None else None) or ip
            ports = []
            for port_el in el.findall("ports/port"):
                state = port_el.find("state")
                if state is None or state.get("state") != "open":
                    continue
                service = port_el.find("service")
                attr = service.attrib if service is not None else {}
                number = int(port_el.get("portid", 0))
                ports.append({
                    "port": number, "protocol": port_el.get("protocol", "tcp"), "service": attr.get("name", f"port-{number}"),
                    "product": attr.get("product", ""), "version": attr.get("version", ""), "state": "open",
                })
                for script in port_el.findall("script"):
                    # Only the structured verdict counts: free text also says "NOT VULNERABLE"
                    states = [e.text or "" for e in script.iter("elem") if e.get("key") == "state"]
                    vulnerable = any(st.strip().upper() in ("VULNERABLE", "LIKELY VULNERABLE", "VULNERABLE (EXPLOITABLE)") for st in states)
                    output = script.get("output", "")
                    if not output.strip() or output.strip().startswith("ERROR"):
                        continue
                    findings.append({
                        "host": hostname, "port": number, "protocol": port_el.get("protocol", "tcp"),
                        "service": attr.get("name", ""), "title": f"Nmap Script: {script.get('id', 'nmap-script')}",
                        "severity": "high" if vulnerable else "info", "cvss": 7.5 if vulnerable else 0.0,
                        "cve_ids": ", ".join(sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", output)))) if vulnerable else "",
                        "source_engine": "nmap", "description": f"Output dello script Nmap {script.get('id', '')}",
                        "evidence": output[:4000],
                        "remediation": "Esaminare il servizio identificato e applicare le patch raccomandate."
                        if vulnerable else "Nessuna azione richiesta: informazione raccolta per l'inventario.",
                    })
            if ports or (status is not None and status.get("state") == "up" and status.get("reason") != "user-set"):
                hosts.append({"ip": ip, "hostname": hostname, "os": "", "ports": ports})
            el.clear()
    except (ET.ParseError, OSError):
        pass
    return gave_up


def run_nmap(job: Job, targets: List[ProbeTarget], config: Dict[str, Any]):
    nmap_path = shutil.which("nmap")
    if not nmap_path:
        return [], [], _outcome("skipped", "Nmap non installato sulla macchina della probe")

    base = [nmap_path, "-sV"]
    ignored = []
    raw_flags = config.get("nmap_flags") or config.get("nmap_args") or []
    try:
        tokens = shlex.split(raw_flags) if isinstance(raw_flags, str) else [str(x) for x in raw_flags]
    except ValueError:
        tokens = []
    for token in tokens:
        if token in _ALLOWED_NMAP_FLAGS:
            if token not in base:
                base.append(token)
        else:
            ignored.append(token)
    if ignored:
        job.log(f"[Nmap Engine] Opzioni non consentite su una probe, ignorate: {' '.join(ignored)[:300]}", "WARN")
    ports = _parse_ports(config.get("ports") or config.get("custom_ports"))
    if ports and "-F" not in base:
        base += ["-p", ",".join(str(p) for p in ports) if len(ports) < 2000 else f"{ports[0]}-{ports[-1]}"]
    if all(t.network is None for t in targets) and "-Pn" not in base:
        base.append("-Pn")

    hosts: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    problems: List[str] = []
    families = {
        "": [t.host for t in targets if ":" not in t.host],
        "-6": [t.host for t in targets if ":" in t.host],
    }
    for family, names in families.items():
        if not names:
            continue
        fd, xml_path = tempfile.mkstemp(prefix="uriel_nmap_", suffix=".xml")
        os.close(fd)
        try:
            cmd = base + ([family] if family else []) + ["-oX", xml_path, "--"] + list(dict.fromkeys(names))
            code, err = run_tool(cmd, NMAP_TIMEOUT, job.stop)
            gave_up = _parse_nmap_xml(xml_path, hosts, findings)
            if code is None:
                problems.append(f"interrotto dopo {NMAP_TIMEOUT // 60} minuti")
            elif code != 0:
                problems.append(f"uscito con codice {code}: {err}")
            if gave_up:
                problems.append(f"{gave_up} host non completati per timeout")
        finally:
            os.unlink(xml_path)
    if problems:
        return hosts, findings, _outcome("partial" if hosts else "failed", "; ".join(problems))
    return hosts, findings, _outcome()


def _web_urls(targets: List[ProbeTarget], hosts: List[Dict[str, Any]]) -> List[str]:
    """URLs the user wrote, plus the web ports found open."""
    urls = [f"{t.scheme}://{_url_host(t.host)}{f':{t.port}' if t.port else ''}" for t in targets if t.scheme]
    for h in hosts:
        for p in h["ports"]:
            if p["port"] in WEB_PORTS or "http" in p["service"]:
                scheme = "https" if p["port"] in (443, 8443) or "https" in p["service"] or "ssl" in p["service"] else "http"
                urls.append(f"{scheme}://{_url_host(h['hostname'] or h['ip'])}:{p['port']}")
    if not urls:
        urls = [f"{s}://{_url_host(t.host)}{f':{t.port}' if t.port else ''}" for t in targets if t.network is None for s in ("https", "http")]
    return list(dict.fromkeys(u.replace(":443", "") if u.startswith("https") and u.endswith(":443")
                              else (u[:-3] if u.startswith("http:") and u.endswith(":80") else u) for u in urls))


def run_nuclei(job: Job, urls: List[str], config: Dict[str, Any]):
    nuclei_path = shutil.which("nuclei")
    if not nuclei_path:
        return [], [], _outcome("skipped", "Nuclei non installato sulla macchina della probe")
    if not urls:
        return [], [], _outcome("skipped", "Nessun servizio web da analizzare")

    findings: List[Dict[str, Any]] = []

    def as_text(value: Any) -> str:
        return ", ".join(str(v) for v in value) if isinstance(value, list) else str(value or "")

    def on_line(line: str) -> None:
        try:
            obj = json.loads(line)
            info = obj.get("info") or {}
            cls = info.get("classification") or {}
            parts = urllib.parse.urlsplit(obj.get("matched-at") or obj.get("host") or "")
            findings.append({
                "host": parts.hostname or obj.get("host", ""),
                "port": int(obj.get("port") or parts.port or (443 if parts.scheme == "https" else 80)),
                "protocol": "tcp", "service": obj.get("type", "http"),
                "title": info.get("name") or obj.get("template-id", "Nuclei Finding"),
                "severity": str(info.get("severity", "info")).lower(),
                "cvss": float(cls.get("cvss-score") or 0.0),
                "cve_ids": as_text(cls.get("cve-id")).upper(), "cwe_id": as_text(cls.get("cwe-id")).upper(),
                "source_engine": "nuclei", "description": as_text(info.get("description")),
                "evidence": f"Template: {obj.get('template-id', '')}\nMatched at: {obj.get('matched-at', '')}",
                "remediation": as_text(info.get("remediation")) or "Verificare il risultato e applicare gli aggiornamenti del produttore.",
            })
        except (ValueError, TypeError, AttributeError):
            pass

    fd, list_path = tempfile.mkstemp(prefix="uriel_nuclei_", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(urls) + "\n")
        cmd = [nuclei_path, "-l", list_path, "-jsonl", "-silent", "-no-color"]
        for key, option in (("nuclei_tags", "-tags"), ("nuclei_severities", "-severity"), ("nuclei_severity", "-severity")):
            values = [str(v) for v in (config.get(key) or []) if _NUCLEI_WORD_RE.match(str(v))] if isinstance(config.get(key), list) else []
            if values and option not in cmd:
                cmd += [option, ",".join(values)]
        code, err = run_tool(cmd, NUCLEI_TIMEOUT, job.stop, on_line)
    finally:
        os.unlink(list_path)
    if code is None:
        return [], findings, _outcome("partial", f"interrotto dopo {NUCLEI_TIMEOUT // 60} minuti")
    if code != 0:
        return [], findings, _outcome("partial" if findings else "failed", f"uscito con codice {code}: {err}")
    return [], findings, _outcome()


def run_zap(job: Job, urls: List[str], config: Dict[str, Any]):
    zap_path = _find_zap_bin()
    if not zap_path:
        return [], [], _outcome("skipped", "OWASP ZAP non installato sulla macchina della probe")
    if not urls:
        return [], [], _outcome("skipped", "Nessun servizio web da analizzare")

    active = str(config.get("zap_mode") or "baseline").lower() == "full"
    limit = 6
    problems = [f"analizzati {limit} URL su {len(urls)}"] if len(urls) > limit else []
    findings: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="uriel_zap_") as work:
        report = os.path.join(work, "report.xml")
        # Automation plan instead of -quickurl, which always runs active attacks. JSON is valid YAML.
        jobs: List[Dict[str, Any]] = [
            {"type": "spider", "parameters": {"maxDuration": 5}},
            {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
        ]
        if active:
            jobs.append({"type": "activeScan", "parameters": {"maxScanDurationInMins": 20}})
        jobs.append({"type": "report", "parameters": {"template": "traditional-xml", "reportDir": work, "reportFile": "report.xml"}})
        plan = os.path.join(work, "plan.yaml")
        with open(plan, "w", encoding="utf-8") as fh:
            json.dump({
                "env": {"contexts": [{"name": "urielscan", "urls": urls[:limit]}], "parameters": {"failOnError": False, "progressToStdout": True}},
                "jobs": jobs,
            }, fh)
        code, err = run_tool([zap_path, "-cmd", "-dir", os.path.join(work, "home"), "-autorun", plan], ZAP_TIMEOUT, job.stop)
        if not os.path.isfile(report):
            reason = f"interrotto dopo {ZAP_TIMEOUT // 60} minuti" if code is None else f"nessun report prodotto (codice {code}): {err}"
            return [], [], _outcome("failed", reason)
        try:
            root = ET.parse(report).getroot()
        except ET.ParseError:
            return [], [], _outcome("failed", "report ZAP illeggibile")

    def plain(el: ET.Element, tag: str) -> str:
        return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", el.findtext(tag) or "")).strip()

    levels = {3: ("high", 7.5), 2: ("medium", 5.3), 1: ("low", 3.1)}
    for site in root.findall("site"):
        port = int(site.get("port") or 80)
        for alert in site.findall("alerts/alertitem"):
            if alert.findtext("confidence") == "0":  # flagged by ZAP itself as false positive
                continue
            risk = alert.findtext("riskcode") or "0"
            severity, cvss = levels.get(int(risk) if risk.isdigit() else 0, ("info", 0.0))
            cwe = (alert.findtext("cweid") or "").strip()
            uris = [i.findtext("uri") or "" for i in alert.findall("instances/instance")][:5]
            findings.append({
                "host": site.get("host") or "", "port": port, "protocol": "tcp",
                "service": "https" if site.get("ssl") == "true" else "http",
                "title": (alert.findtext("alert") or "OWASP ZAP Finding").strip(), "severity": severity, "cvss": cvss,
                "cve_ids": "", "cwe_id": f"CWE-{cwe}" if cwe.isdigit() and int(cwe) > 0 else "", "source_engine": "zap",
                "description": plain(alert, "desc"), "evidence": "\n".join(uris), "remediation": plain(alert, "solution"),
                "mitre_tactic": "Initial Access", "mitre_technique": "T1190 - Exploit Public-Facing Application",
            })
    return [], findings, _outcome("partial" if problems else "ok", "; ".join(problems))


# ==========================================
# SCAN EXECUTION CONTROLLER
# ==========================================

def _merge_hosts(hosts: List[Dict[str, Any]], more: List[Dict[str, Any]]) -> None:
    for new in more:
        known = next((h for h in hosts if h["ip"] == new["ip"]), None)
        if not known:
            hosts.append(new)
            continue
        by_port = {(p["port"], p["protocol"]): p for p in known["ports"]}
        for port in new["ports"]:
            by_port[(port["port"], port["protocol"])] = {**by_port.get((port["port"], port["protocol"]), {}), **port}
        known["ports"] = [by_port[k] for k in sorted(by_port)]


def execute_job(client: ProbeClient, job_data: Dict[str, Any], engines_info: Optional[Dict[str, Any]] = None) -> None:
    job = Job(job_data["id"])
    engines = job_data.get("engines") or ["native"]
    config = job_data.get("config") or {}
    targets, rejected = parse_targets(job_data.get("targets", ""))
    hosts: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    status: Dict[str, Dict[str, Any]] = {}
    error = ""

    job.log(f"Job #{job.scan_id} preso in carico dalla Probe Remota UrielScan v{VERSION}.")
    if rejected:
        job.log(f"Target non validi, ignorati: {', '.join(rejected)[:300]}", "WARN")

    finished = threading.Event()

    def keep_in_touch() -> None:
        """While engines run: progress every 5 s, heartbeat every 30 s, and listen for Stop."""
        ticks = 0
        while not finished.wait(5):
            try:
                job.report(client)
                ticks += 1
                if engines_info and ticks % 6 == 0:
                    client.heartbeat(engines_info)
            except RuntimeError as exc:
                print(f"[JOB #{job.scan_id}] Server non raggiungibile: {exc}")

    reporter = threading.Thread(target=keep_in_touch, daemon=True)
    try:
        job.report(client)
        job.check()
        reporter.start()
        if not targets:
            raise ValueError("Nessun target valido nel job")

        native = {"native", "native_net", "native_web"} & set(engines)
        steps: List[Tuple[str, int, str, Callable[[], Any]]] = []
        if native:
            steps.append((sorted(native)[0] if len(native) == 1 else "native", 10, "Scansione nativa in corso...", lambda: run_native(
                job, targets, config, net=bool(native & {"native", "native_net"}), web=bool(native & {"native", "native_web"}))))
        if "nmap" in engines:
            steps.append(("nmap", 45, "Esecuzione scansione Nmap locale...", lambda: run_nmap(job, targets, config)))
        if "nuclei" in engines:
            steps.append(("nuclei", 65, "Esecuzione scansione Nuclei locale...", lambda: run_nuclei(job, _web_urls(targets, hosts), config)))
        if "zap" in engines:
            steps.append(("zap", 85, "Esecuzione OWASP ZAP locale...", lambda: run_zap(job, _web_urls(targets, hosts), config)))
        for name in sorted(set(engines) - {"native", "native_net", "native_web", "nmap", "nuclei", "zap"}):
            status[name] = _outcome("skipped", "Motore non disponibile sulla probe remota")

        for name, progress, label, run in steps:
            job.check()
            job.step(progress, label)
            job.log(f"[{name}] {label}")
            try:
                new_hosts, new_findings, outcome = run()
            except ScanStopped:
                raise
            except Exception as exc:  # one engine failing must not cost the results of the others
                new_hosts, new_findings, outcome = [], [], _outcome("failed", f"{type(exc).__name__}: {exc}")
            _merge_hosts(hosts, new_hosts)
            findings.extend(new_findings)
            status[name] = {**outcome, "findings": len(new_findings)}
            level = "INFO" if outcome["status"] == "ok" else "WARN"
            job.log(f"[{name}] {outcome['status']}: {len(new_findings)} finding. {outcome['reason']}".rstrip(), level)
    except ScanStopped:
        job.log("Scansione interrotta dal server.", "WARN")
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        job.log(f"Errore durante esecuzione job remoto: {error}", "ERROR")
    finally:
        finished.set()
        if reporter.is_alive():
            reporter.join(timeout=30)

    if not error and not any(s["status"] in ("ok", "partial") for s in status.values()):
        error = "Nessun motore ha completato la scansione"
    with job.lock:
        fresh = job.logs[job.sent:]
    client.upload_results(job.scan_id, {
        "status": "failed" if error else "completed",
        "error": error,
        "engine_status": status,
        "hosts": hosts,
        "logs": fresh,
        "findings": findings,
    })
    print(f"[JOB #{job.scan_id}] Risultati inviati: {len(findings)} finding{' (scansione fallita)' if error else ''}.")


# ==========================================
# MAIN LOOP
# ==========================================

def run_probe_loop(
    server: str,
    token: str,
    interval: int = 5,
    insecure: bool = False,
    run_once: bool = False,
    ca_bundle: Optional[str] = None,
) -> None:
    client = ProbeClient(server, token, insecure=insecure, ca_bundle=ca_bundle)
    engines = detect_local_engines()

    print("=" * 60)
    print(f" UrielScan Standalone Remote Probe Agent v{VERSION}")
    print(f" Server:   {server}")
    print(f" Insecure: {insecure}")
    print(f" Engines:  Native=OK, Nmap={'OK' if engines['nmap']['installed'] else 'NO'}, Nuclei={'OK' if engines['nuclei']['installed'] else 'NO'}, ZAP={'OK' if engines['zap']['installed'] else 'NO'}")
    print("=" * 60)
    if server.lower().startswith("http://") and urllib.parse.urlsplit(server).hostname not in ("127.0.0.1", "localhost", "::1"):
        print("[ATTENZIONE] Connessione al server in chiaro: usare https.")

    failures = 0
    while True:
        try:
            engines = detect_local_engines()
            client.heartbeat(engines)
            if failures:
                print(f"[{now_time_str()}] Connessione al server ripristinata.")
            failures = 0
            job = client.get_next_job()
            if job:
                print(f"[{now_time_str()}] Job #{job['id']} ('{job.get('name')}') assegnato.")
                execute_job(client, job, engines)
        except Exception as e:
            failures += 1
            print(f"[{now_time_str()}] Errore ciclo probe: {e}")

        if run_once:
            break
        # Back off when the server is down or the key was revoked, up to five minutes
        time.sleep(min(300, interval * 2 ** min(failures, 6)))


def _runtime_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _configure_windowless_streams() -> None:
    """Redirect None stdout/stderr (PyInstaller --noconsole / SYSTEM task) cleanly to probe.log."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    candidates = [_runtime_base_dir() / "probe.log", Path(tempfile.gettempdir()) / "urielscan_probe.log"]
    log_fh = None
    for cand in candidates:
        try:
            cand.parent.mkdir(parents=True, exist_ok=True)
            if cand.exists() and cand.stat().st_size > 5 * 1024 * 1024:
                os.replace(cand, cand.with_suffix(".log.1"))
            log_fh = open(cand, "a", encoding="utf-8", buffering=1)
            break
        except OSError:
            continue
    if log_fh is None:
        log_fh = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = log_fh
    if sys.stderr is None:
        sys.stderr = log_fh


def _extract_msi_config_payload(msi_path: Path) -> Dict[str, Any]:
    raw = msi_path.read_bytes()
    start_idx = raw.find(CFG_MARKER_START)
    if start_idx == -1:
        raise RuntimeError(f"Configuration marker not found inside MSI: {msi_path}")
    payload_start = start_idx + len(CFG_MARKER_START)
    end_idx = raw.find(CFG_MARKER_END, payload_start)
    if end_idx == -1:
        raise RuntimeError(f"Unterminated configuration marker inside MSI: {msi_path}")
    raw_json = raw[payload_start:end_idx].decode("utf-8").strip()
    return json.loads(raw_json)


def _find_msi_with_config(raw_candidates: List[str], log_fn) -> Optional[Tuple[Path, Dict[str, Any]]]:
    for raw in raw_candidates:
        cleaned = (raw or "").strip().strip('"')
        if not cleaned or cleaned.startswith("["):
            continue
        p = Path(cleaned)
        if not p.is_file():
            continue
        try:
            cfg = _extract_msi_config_payload(p)
            if isinstance(cfg, dict) and cfg.get("token"):
                log_fn(f"Loaded config from candidate MSI: {p}")
                return p, cfg
        except Exception as exc:
            log_fn(f"Skipped candidate MSI {p}: {exc}")

    # Fallback: search recent *.msi files in C:\Windows\Installer (last 15 min, newest 8)
    win_inst = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Installer"
    if win_inst.is_dir():
        now = time.time()
        recent: List[Tuple[float, Path]] = []
        try:
            for item in win_inst.iterdir():
                if item.is_file() and item.suffix.lower() == ".msi":
                    try:
                        mt = item.stat().st_mtime
                        if now - mt <= 900.0:
                            recent.append((mt, item))
                    except OSError:
                        pass
        except OSError:
            pass
        recent.sort(key=lambda x: x[0], reverse=True)
        for _, msi_cand in recent[:8]:
            try:
                cfg = _extract_msi_config_payload(msi_cand)
                if isinstance(cfg, dict) and cfg.get("token"):
                    log_fn(f"Loaded config from Windows Installer cache: {msi_cand}")
                    return msi_cand, cfg
            except Exception:
                continue
    return None


def _install_from_msi_data(raw_data: str) -> None:
    parts: Dict[str, str] = {}
    for seg in (raw_data or "").split(";"):
        if "=" in seg:
            k, v = seg.split("=", 1)
            parts[k.strip().lower()] = v.strip()

    base_dir = _runtime_base_dir()
    raw_dir = (parts.get("dir") or "").strip().strip('"')
    if not raw_dir or raw_dir.startswith("["):
        raw_dir = str(base_dir)
    install_dir = Path(raw_dir).resolve()
    install_dir.mkdir(parents=True, exist_ok=True)
    log_path = install_dir / "msi_install.log"

    def _msi_log(msg: str) -> None:
        line = f"[{datetime.now(timezone.utc).isoformat()}] {msg}\n"
        try:
            with open(log_path, "a", encoding="utf-8") as lf:
                lf.write(line)
        except OSError:
            pass

    _msi_log(f"Starting MSI post-install (raw_data={raw_data!r})")
    found = _find_msi_with_config([parts.get("db", ""), parts.get("msi", "")], _msi_log)
    if not found:
        cfg_file = install_dir / "probe_config.json"
        if cfg_file.exists():
            _msi_log("Using pre-existing probe_config.json")
            return
        _msi_log("ERROR: Unable to locate MSI payload configuration.")
        raise RuntimeError("Installer database config payload not found.")

    _, cfg = found

    ca_pem = str(cfg.pop("ca_pem", "") or "").strip()
    ca_path = install_dir / "cacert.pem"
    if ca_pem:
        parts_pem = [ca_pem]
        if certifi is not None:
            try:
                parts_pem.append(Path(certifi.where()).read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                pass
        ca_path.write_text("\n".join(parts_pem) + "\n", encoding="utf-8")
        cfg["cacert"] = str(ca_path)

    cfg_path = install_dir / "probe_config.json"
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    if os.name == "nt" and os.environ.get("URIELSCAN_MSI_SKIP_TASK") != "1":
        # The file holds the probe key: only SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) may read it
        acl = subprocess.run(
            ["icacls", str(cfg_path), "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"],
            capture_output=True, text=True, check=False,
        )
        _msi_log(f"icacls rc={acl.returncode}")
    _msi_log(f"Wrote probe_config.json for server={cfg.get('server_url')}")

    exe_path = Path(sys.executable).resolve() if getattr(sys, "frozen", False) else (install_dir / "urielscan_probe.exe")
    if os.name == "nt" and exe_path.exists() and os.environ.get("URIELSCAN_MSI_SKIP_TASK") != "1":
        task_name = "UrielScanRemoteProbe"
        cmd_tr = f'"{exe_path}" --config "{cfg_path}"'
        r1 = subprocess.run(
            ["schtasks", "/Create", "/F", "/TN", task_name, "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST", "/TR", cmd_tr],
            capture_output=True,
            text=True,
            check=False,
        )
        r2 = subprocess.run(["schtasks", "/Run", "/TN", task_name], capture_output=True, text=True, check=False)
        _msi_log(f"schtasks Create rc={r1.returncode}, Run rc={r2.returncode}")
    else:
        _msi_log("Skipped schtasks registration.")


def _uninstall_probe_service(install_dir_raw: str) -> None:
    if os.name == "nt":
        task_name = "UrielScanRemoteProbe"
        subprocess.run(["schtasks", "/End", "/TN", task_name], capture_output=True, check=False)
        subprocess.run(["schtasks", "/Delete", "/F", "/TN", task_name], capture_output=True, check=False)
    cleaned_dir = install_dir_raw.strip()
    if cleaned_dir.lower().startswith("dir="):
        cleaned_dir = cleaned_dir.split("=", 1)[1].split(";", 1)[0].strip()
    base_dir = Path(cleaned_dir).resolve() if cleaned_dir else _runtime_base_dir()
    for fname in ("probe_config.json", "cacert.pem"):
        fp = base_dir / fname
        if fp.exists():
            try:
                fp.unlink()
            except Exception:
                pass


def main():
    _configure_windowless_streams()

    parser = argparse.ArgumentParser(description="UrielScan Standalone Remote Probe Agent")
    parser.add_argument("--config", default="", help="Percorso probe_config.json (auto-rilevato nella cartella dell'eseguibile se presente)")
    parser.add_argument("--server", default="", help="UrielScan server URL (es. https://uriel.msp.com o http://127.0.0.1:8000)")
    parser.add_argument("--token", default="", help="Agent token (preferisci variabile URIELSCAN_AGENT_TOKEN o --token-file)")
    parser.add_argument("--token-file", default="", help="Percorso file contenente il token dell'agente")
    parser.add_argument("--cacert", default="", help="Percorso bundle CA PEM per verifica TLS del server")
    parser.add_argument("--interval", type=int, default=5, help="Intervallo polling e heartbeat in secondi (default: 5)")
    parser.add_argument("--insecure", action="store_true", help="Disabilita verifica certificato SSL del server (per certificati self-signed)")
    parser.add_argument("--once", action="store_true", help="Esegue un solo ciclo di heartbeat/job ed esce")
    parser.add_argument("--install-from-msi-data", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--uninstall-probe", default=None, help=argparse.SUPPRESS)

    args = parser.parse_args()

    if args.install_from_msi_data is not None:
        _install_from_msi_data(args.install_from_msi_data)
        return

    if args.uninstall_probe is not None:
        _uninstall_probe_service(args.uninstall_probe)
        return

    base_dir = _runtime_base_dir()
    cfg: Dict[str, Any] = {}
    cfg_candidate = Path(args.config) if args.config else (base_dir / "probe_config.json")
    if cfg_candidate.exists():
        try:
            cfg = json.loads(cfg_candidate.read_text(encoding="utf-8"))
        except Exception as exc:
            parser.error(f"Impossibile leggere file di configurazione {cfg_candidate}: {exc}")

    server = (args.server or cfg.get("server_url") or os.environ.get("URIELSCAN_SERVER_URL", "")).strip()
    if not server:
        parser.error("--server richiesto (oppure impostabile via probe_config.json).")

    token = (args.token or os.environ.get("URIELSCAN_AGENT_TOKEN", "") or cfg.get("token", "")).strip()
    if not token and args.token_file:
        with open(args.token_file, "r", encoding="utf-8") as tf:
            token = tf.read().strip()
    if not token:
        parser.error("Token richiesto: passa --token, --token-file, probe_config.json oppure imposta URIELSCAN_AGENT_TOKEN.")

    ca_bundle = (args.cacert or cfg.get("cacert") or "").strip() or None
    if not ca_bundle and (base_dir / "cacert.pem").exists():
        ca_bundle = str(base_dir / "cacert.pem")

    insecure = bool(args.insecure or cfg.get("insecure", False))
    interval = int(args.interval if args.interval != 5 else cfg.get("interval", 5))

    try:
        run_probe_loop(
            server=server,
            token=token,
            interval=max(2, interval),
            insecure=insecure,
            run_once=args.once,
            ca_bundle=ca_bundle,
        )
    except KeyboardInterrupt:
        print("\nProbe arrestata dall'utente.")


if __name__ == "__main__":
    main()
