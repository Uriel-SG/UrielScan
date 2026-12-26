import asyncio
import io
import ipaddress
import json
import os
import platform
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from backend.crypto import write_private_file
from backend.database import DATA_DIR
from backend.scanners.archive_utils import safe_extract_zip
from backend.scanners.common import EngineStatus, StopCheck, run_process
from backend.scanners.release_fetch import download_release_asset, download_verified
from backend.scanners.scan_run import ScanRun, isolated_env, start_in_background

BASE_DIR = Path(__file__).resolve().parent.parent.parent
BIN_DIR = BASE_DIR / "bin"
NETEXEC_DIR = BIN_DIR / "netexec"
NXC_VENV_DIR = BIN_DIR / "nxc_venv"
BH_VENV_DIR = BIN_DIR / "bloodhound_venv"
AZUREHOUND_DIR = BIN_DIR / "azurehound"
ENUM4LINUX_DIR = BIN_DIR / "enum4linux-ng"
ENUM4LINUX_VENV_DIR = BIN_DIR / "enum4linux_venv"
EXPORTS_DIR = DATA_DIR / "bloodhound_exports"

BLOODHOUND_PACKAGE = "bloodhound==1.9.0"
ENUM4LINUX_COMMIT = "288826fd9ee89b61d846e59f17b77bae4fb671ee"
ENUM4LINUX_SHA256 = "a948a9d105594931b083ce864c4019ffe137f3b30cba6ddf0bec331da748147d"
ENUM4LINUX_PACKAGES = ("impacket==0.13.1", "ldap3==2.9.1", "PyYAML==6.0.5")
ENUM4LINUX_SAMBA_TOOLS = ("nmblookup", "net", "rpcclient", "smbclient")

NETEXEC_PROTOCOLS: List[str] = ["smb", "ldap", "winrm", "rdp", "mssql", "ssh"]
NETEXEC_CHECKS: List[str] = [
    "smb_signing",
    "smbv1",
    "null_shares",
    "ldap_anon",
    "pass_pol",
    "kerberoast",
    "asrep",
    "adcs",
    "delegation",
    "laps",
]

# Application permissions of Microsoft Graph that lead to control of the tenant (ids from the permissions reference)
_HIGH_RISK_GRAPH_ROLES = {
    "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": "RoleManagement.ReadWrite.Directory",
    "06b708a9-e830-4db3-a914-8e69da51d44f": "AppRoleAssignment.ReadWrite.All",
    "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9": "Application.ReadWrite.All",
    "19dbc75e-c2e2-444c-a770-ec69d8559fc7": "Directory.ReadWrite.All",
    "dd199f4a-f148-40a4-a2ec-f0069cc799ec": "RoleAssignmentSchedule.ReadWrite.Directory",
    "50483e42-d915-4231-9639-7fdb7fd190e5": "UserAuthenticationMethod.ReadWrite.All",
}
_HIGH_RISK_GRAPH_NAMES = {name.lower() for name in _HIGH_RISK_GRAPH_ROLES.values()} | {"privilegedroleadministrator"}
_GLOBAL_ADMIN_ROLE = "62e90394-69f5-4237-9190-012177145e10"
# Directory Readers, Guest User, User: held by default, not a privilege
_BENIGN_ENTRA_ROLES = {
    "88d8e3e3-8f55-4a1e-953a-9b9898b8876b",
    "10dae51f-b6af-4016-8d66-8c2a99b929b3",
    "a0b1b346-4d3e-4e8b-98f8-753987be4970",
}
_MICROSOFT_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"

_USERNAME_RE = re.compile(r"^[^\s\x00-\x1f\"/\\\[\]:;|=,+*?<>%-][^\x00-\x1f\"/\\\[\]:;|=,+*?<>%]{0,103}$")
_DOMAIN_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_-]{1,63})*$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,63}$")
_AZURE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

MAX_PER_HOST_TARGETS = 16


# ---------------------------------------------------------------------
# Tool Detection & Isolated Installers
# ---------------------------------------------------------------------

def _venv_exe(venv_dir: Path, names: List[str]) -> Optional[Path]:
    sub = "Scripts" if os.name == "nt" else "bin"
    for n in names:
        p = venv_dir / sub / n
        if p.is_file():
            return p
    return None


def _venv_python(venv_dir: Path) -> Optional[Path]:
    return _venv_exe(venv_dir, ["python.exe", "python"])


def _find_netexec_binary() -> Optional[Path]:
    """Locate standalone NetExec binary in bin/netexec, legacy venv, or system PATH."""
    target_names = ("nxc.exe", "netexec.exe") if os.name == "nt" else ("nxc", "netexec")
    if NETEXEC_DIR.is_dir():
        for name in target_names:
            for p in NETEXEC_DIR.rglob(name):
                if p.is_file():
                    return p
    venv_hit = _venv_exe(NXC_VENV_DIR, ["nxc.exe", "netexec.exe", "nxc", "netexec"])
    if venv_hit:
        return venv_hit
    if w := (shutil.which("nxc") or shutil.which("netexec")):
        return Path(w)
    return None


def _find_azurehound_binary() -> Optional[Path]:
    for name in ("azurehound.exe", "azurehound") if os.name == "nt" else ("azurehound",):
        p = AZUREHOUND_DIR / name
        if p.is_file():
            return p
    return Path(w) if (w := shutil.which("azurehound")) else None


def _responder_home() -> Optional[Path]:
    """Folder with Responder.py and its Responder.conf: both are needed to control what Responder does."""
    candidates: List[Path] = []
    if custom := os.environ.get("URIELSCAN_RESPONDER_DIR", "").strip():
        candidates.append(Path(custom))
    if w := shutil.which("Responder.py"):
        candidates.append(Path(w).resolve().parent)
    candidates += [Path("/usr/share/responder"), Path("/opt/Responder"), Path("/opt/responder")]
    for c in candidates:
        if (c / "Responder.py").is_file() and (c / "Responder.conf").is_file():
            return c
    return None


def _require_root_for_active() -> None:
    """Responder.py refuses to start without root. Say so, instead of reporting a test that never ran as clean."""
    if os.name != "nt" and os.geteuid() != 0:
        raise RuntimeError("Responder Active Mode va avviato come root: il servizio di UrielScan non lo è, per sicurezza. Usa una macchina di test nella LAN del cliente, oppure la Passive Mode.")


def detect_internal_tools() -> Dict[str, Dict[str, Any]]:
    nxc_bin = _find_netexec_binary()
    bh_bin = _venv_exe(BH_VENV_DIR, ["bloodhound-python.exe", "bloodhound-python"]) or (
        Path(w) if (w := shutil.which("bloodhound-python")) else None
    )
    ah_bin = _find_azurehound_binary()
    e4l_local = ENUM4LINUX_DIR / "enum4linux-ng.py"
    if e4l_local.is_file() and _venv_python(ENUM4LINUX_VENV_DIR):
        e4l_bin: Optional[Path] = e4l_local
    else:
        e4l_bin = Path(w) if (w := shutil.which("enum4linux-ng") or shutil.which("enum4linux-ng.py")) else None
    resp_home = _responder_home()

    def _entry(bin_p: Optional[Path], version_hint: str, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return {
            "installed": bin_p is not None,
            "path": str(bin_p) if bin_p else "",
            "version": version_hint if bin_p else "Not installed",
            **(extra or {}),
        }

    return {
        "netexec": _entry(nxc_bin, "NetExec CLI"),
        "bloodhound": _entry(bh_bin, "bloodhound-python"),
        "azurehound": _entry(ah_bin, "AzureHound CLI"),
        "enum4linux_ng": _entry(
            e4l_bin,
            "enum4linux-ng (Linux native / JSON)" if platform.system() != "Windows" else "Script ready (Samba tools Linux-only)",
        ),
        "responder": {
            "installed": True,  # Native Python passive sniffer always works cross-platform
            "active_binary": resp_home is not None,
            "path": str(resp_home / "Responder.py") if resp_home else "native-passive-udp",
            "version": "Responder Active + Native Passive" if resp_home else "Native Passive UDP Sniffer (Active requires Linux responder)",
        },
    }


async def _install_in_venv(venv_dir: Path, packages: Iterable[str]) -> None:
    """Create the venv if needed and install pinned packages. Raises RuntimeError with the reason."""
    if not _venv_python(venv_dir):
        made = await run_process([sys.executable, "-m", "venv", str(venv_dir)], timeout=180)
        if not made.ok or not _venv_python(venv_dir):
            raise RuntimeError(f"creazione venv fallita: {made.error_tail(250)}")
    done = await run_process(
        [str(_venv_python(venv_dir)), "-m", "pip", "install", "--disable-pip-version-check", "--no-input", *packages], timeout=900
    )
    if not done.ok:
        raise RuntimeError("timeout di pip" if done.timed_out else (done.error_tail(300) or done.text.strip()[-300:]))


async def install_internal_tool(tool_name: str) -> Dict[str, Any]:
    """Provision an Internal/AD tool inside isolated bin/ directories, from pinned and verified sources."""
    t = (tool_name or "").strip().lower()
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    sys_name = platform.system()
    machine = platform.machine().lower()
    arch = "amd64" if machine in ("x86_64", "amd64") else ("arm64" if machine in ("arm64", "aarch64") else machine)

    try:
        if t == "netexec":
            token = {"Windows": "windows", "Darwin": "macos"}.get(sys_name, "ubuntu")
            if sys_name == "Linux" and arch != "amd64":
                return {"success": False, "message": "NetExec non pubblica un binario per questa architettura: installalo con 'pipx install git+https://github.com/Pennyw0rth/NetExec' e verrà rilevato dal PATH."}
            tag, archive = await download_release_asset(
                "Pennyw0rth/NetExec",
                lambda names: next((n for n in names if token in n.lower() and n.lower().endswith(".zip")), None),
                NETEXEC_DIR,
            )
            try:
                await asyncio.to_thread(safe_extract_zip, archive, NETEXEC_DIR)
            finally:
                archive.unlink(missing_ok=True)
            found = _find_netexec_binary()
            if found and os.name != "nt" and NETEXEC_DIR in found.parents:
                os.chmod(found, 0o755)
            det = detect_internal_tools()["netexec"]
            return {"success": det["installed"], "message": f"NetExec {tag} installato in bin/netexec." if det["installed"] else "Archivio NetExec estratto ma binario non trovato.", **det}

        if t == "bloodhound":
            await _install_in_venv(BH_VENV_DIR, [BLOODHOUND_PACKAGE])
            det = detect_internal_tools()[t]
            return {"success": det["installed"], "message": f"{BLOODHOUND_PACKAGE} installato.", **det}

        if t == "azurehound":
            sys_os = {"Windows": "windows", "Darwin": "darwin"}.get(sys_name, "linux")
            tag, archive = await download_release_asset(
                "SpecterOps/AzureHound",
                lambda names: next((n for n in names if n.lower().endswith(f"_{sys_os}_{arch}.zip")), None),
                AZUREHOUND_DIR,
            )
            try:
                await asyncio.to_thread(safe_extract_zip, archive, AZUREHOUND_DIR)
            finally:
                archive.unlink(missing_ok=True)
            found = _find_azurehound_binary()
            if found and os.name != "nt" and AZUREHOUND_DIR in found.parents:
                os.chmod(found, 0o755)  # zip extraction drops the executable bit
            det = detect_internal_tools()["azurehound"]
            return {"success": det["installed"], "message": f"AzureHound {tag} estratto in bin/azurehound.", **det}

        if t == "enum4linux_ng":
            await download_verified(
                f"https://raw.githubusercontent.com/cddmp/enum4linux-ng/{ENUM4LINUX_COMMIT}/enum4linux-ng.py",
                ENUM4LINUX_DIR / "enum4linux-ng.py",
                ENUM4LINUX_SHA256,
            )
            await _install_in_venv(ENUM4LINUX_VENV_DIR, ENUM4LINUX_PACKAGES)
            det = detect_internal_tools()["enum4linux_ng"]
            missing = [x for x in ENUM4LINUX_SAMBA_TOOLS if not shutil.which(x)]
            note = f" Mancano gli strumenti samba: {', '.join(missing)} (su Debian/Ubuntu: apt install smbclient samba-common-bin)." if missing else ""
            return {"success": det["installed"], "message": f"enum4linux-ng installato in bin/enum4linux-ng.{note}", **det}

        return {"success": False, "message": f"Tool non supportato: {tool_name}"}
    except Exception as exc:
        return {"success": False, "message": f"Errore installazione {tool_name}: {exc}"}


# ---------------------------------------------------------------------
# Pure-Python Parsers & BloodHound / AzureHound Analyzers
# ---------------------------------------------------------------------

_NXC_LINE_RE = re.compile(r"^\s*(?:SMB|LDAPS?|WINRM(?:-SSL)?|RDP|MSSQL|SSH|[A-Z][A-Z0-9_-]{1,15})\s+([0-9A-Za-z.:_-]+)\s+(\d{1,5})\s+(\S+)\s+(.*)$")
_NXC_SHARE_RE = re.compile(r"^(?P<name>\S.*?)\s+(?P<perm>READ,WRITE|READ|WRITE)(?:\s+(?P<rest>.*))?$")
_DEFAULT_SHARES = {"IPC$", "PRINT$", "NETLOGON", "SYSVOL"}
_ADMIN_SHARE_RE = re.compile(r"^(?:ADMIN|[A-Z])\$$", re.IGNORECASE)


def _policy_number(value: Any) -> Optional[int]:
    """Password policy values: a number, or the word None for "not set"."""
    txt = str(value if value is not None else "").strip().lower()
    if txt in ("none", "not set", "no minimum"):
        return 0
    match = re.match(r"^(\d+)\b", txt)
    return int(match.group(1)) if match else None


def parse_netexec_output(
    raw_text: str, target: str, protocol: str = "smb", authenticated: bool = False
) -> List[Dict[str, Any]]:
    """Convert NetExec stdout into structured UrielScan findings.

    Evidence is rebuilt from the parsed fields: NetExec prints the password after a successful login and the
    Kerberos hashes it obtains, and neither may enter a report.
    """
    findings: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    proto = (protocol or "smb").lower()
    default_port = {"smb": 445, "ldap": 389, "winrm": 5985, "rdp": 3389, "mssql": 1433, "ssh": 22}.get(proto, 445)
    shares: Dict[str, Dict[str, List[str]]] = {}
    spn_accounts: Dict[str, Set[str]] = {}
    asrep_accounts: Dict[str, Set[str]] = {}
    delegations: Dict[str, List[str]] = {}
    laps: Dict[str, Set[str]] = {}
    policy: Dict[str, Dict[str, int]] = {}
    pwned: Set[str] = set()
    in_delegation: Set[str] = set()
    anon_users: Dict[str, int] = {}
    enrollment: Dict[str, Set[str]] = {}

    def _push(host: str, title: str, sev: str, cvss: float, ev: str, rem: str, technique: str = "T1046 - Network Service Discovery", tactic: str = "Discovery", cwe: str = "") -> None:
        key = (host, title)
        if key in seen:
            return
        seen.add(key)
        findings.append({
            "host": host or target,
            "port": default_port,
            "protocol": "tcp",
            "service": proto,
            "title": title,
            "severity": sev,
            "cvss": cvss,
            "cve_ids": "",
            "cwe_id": cwe,
            "source_engine": "netexec",
            "description": f"Rilevato da NetExec ({proto.upper()}) durante audit interno su {host or target}.",
            "evidence": ev[:1500],
            "remediation": rem,
            "mitre_tactic": tactic,
            "mitre_technique": technique,
        })

    for raw_ln in (raw_text or "").splitlines():
        ln = _ANSI_RE.sub("", raw_ln).strip()
        match = _NXC_LINE_RE.match(ln)
        if not match:
            continue
        host, name, rest = match.group(1), match.group(3), match.group(4).strip()
        low = rest.lower()

        if rest.startswith("[*]"):
            banner = rest[3:].strip()[:400]
            if "signing:false" in low:
                _push(
                    host,
                    "[NetExec] SMB Signing Disabilitato (Vettore NTLM Relay)",
                    "high", 7.8, banner,
                    "Abilitare 'Require Security Signature' (SMB Signing) tramite GPO su tutti gli endpoint e server Windows.",
                    "T1557 - Adversary-in-the-Middle", "Lateral Movement",
                )
            if "smbv1:true" in low:
                _push(
                    host,
                    "[NetExec] Protocollo SMBv1 Abilitato",
                    "high", 8.1, banner,
                    "Disabilitare immediatamente SMBv1 via PowerShell/GPO e mantenere solo SMBv2/SMBv3.",
                )
            if proto == "ldap" and "signing:none" in low:
                _push(
                    host,
                    "[NetExec] LDAP Signing Non Richiesto dal Domain Controller",
                    "medium", 5.9, banner,
                    "Impostare 'Domain controller: LDAP server signing requirements' su 'Require signing' via GPO.",
                    "T1557 - Adversary-in-the-Middle", "Credential Access",
                )
            if proto == "ldap" and "channel binding:never" in low:
                _push(
                    host,
                    "[NetExec] LDAPS Channel Binding Disattivato",
                    "medium", 5.9, banner,
                    "Impostare 'LDAP server channel binding token requirements' su 'Always' dopo aver verificato i client.",
                    "T1557 - Adversary-in-the-Middle", "Credential Access",
                )
            found_users = re.search(r"enumerated (\d+) domain users", low)
            if proto == "ldap" and found_users and not authenticated:
                anon_users[host] = int(found_users.group(1))
            continue

        if "(pwn3d!)" in low and authenticated:
            pwned.add(f"{host} ({name})")

        for user in re.findall(r"\$krb5tgs\$\d+\$\*([^$*]+)\$", rest):
            spn_accounts.setdefault(host, set()).add(user)
        for user in re.findall(r"\$krb5asrep\$(?:\d+\$)?([^@:$]+)@", rest):
            asrep_accounts.setdefault(host, set()).add(user)
        if "$krb5" in low:
            continue

        laps_row = re.search(r"\bComputer:\s*(\S+)\s+User:.*\bPassword:", rest)
        if laps_row:
            laps.setdefault(host, set()).add(laps_row.group(1))
            continue

        if "pki enrollment" in low:
            enrollment.setdefault(host, set()).add(rest.split(":", 1)[-1].strip()[:200])
            continue
        esc = re.search(r"\bESC(?:1[0-6]|[1-9])\b", rest)
        if esc and "[-]" not in rest:
            _push(
                host,
                "[NetExec] Template ADCS Vulnerabile Rilevato",
                "critical", 9.1, f"Vulnerabilità {esc.group(0)} segnalata su {host} ({name})",
                "Disabilitare enrollment non privilegiato o rimuovere CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT sul template certificato ADCS.",
                "T1649 - Steal or Forge Authentication Certificates", "Privilege Escalation",
            )
            continue

        if rest.startswith("["):
            continue

        length = re.match(r"minimum password length:\s*(.+)$", low)
        lockout = re.match(r"(?:account )?lockout threshold:\s*(.+)$", low)
        if length or lockout:
            number = _policy_number((length or lockout).group(1))
            if number is not None:
                policy.setdefault(host, {})["min_length" if length else "lockout"] = number
            continue

        if rest.startswith("AccountName") and "DelegationType" in rest:
            in_delegation.add(host)
            continue
        if host in in_delegation:
            if not rest.startswith("-") and "constrained" in low:
                delegations.setdefault(host, []).append(re.sub(r"\s{2,}", " | ", rest)[:200])
            continue

        share = _NXC_SHARE_RE.match(rest) if proto == "smb" else None
        if share and not share.group("name").startswith("Share "):
            sname = share.group("name").strip()
            if sname.upper() in _DEFAULT_SHARES and "WRITE" not in share.group("perm"):
                continue
            # The audit account being an administrator is reported once, not once per disk
            if sname.upper() == "IPC$" or (authenticated and _ADMIN_SHARE_RE.match(sname)):
                continue
            kind = "WRITE" if "WRITE" in share.group("perm") else "READ"
            shares.setdefault(host, {}).setdefault(kind, []).append(f"{sname} ({share.group('perm')})")

    for host, kinds in shares.items():
        for kind, items in kinds.items():
            write = kind == "WRITE"
            if authenticated:
                title = f"[NetExec] Share SMB Accessibile all'Account di Audit ({kind})"
                sev, cvss = ("medium", 5.4) if write else ("info", 0.0)
            else:
                title = f"[NetExec] Share SMB Accessibile ({kind} senza credenziali)"
                sev, cvss = ("high", 7.5) if write else ("medium", 5.3)
            _push(
                host, title, sev, cvss, "Share: " + ", ".join(items[:30]),
                "Rimuovere permessi Everyone/Guest/Anonymous sulla share SMB e applicare principio del minimo privilegio NTFS + Share.",
                "T1135 - Network Share Discovery", cwe="CWE-284",
            )
    for host, count in anon_users.items():
        if count > 0:
            _push(
                host,
                "[NetExec] LDAP Bind Anonimo / Enumerazione AD Possibile",
                "medium", 5.5, f"{count} utenti di dominio letti senza credenziali",
                "Rimuovere i permessi di lettura ad ANONYMOUS LOGON / Pre-Windows 2000 Compatible Access e azzerare dsHeuristics per il bind anonimo.",
                "T1087.002 - Account Discovery: Domain Account", cwe="CWE-287",
            )
    for host, users in spn_accounts.items():
        _push(
            host,
            "[NetExec] Account Kerberoastable Rilevato in Active Directory",
            "high", 7.5, f"{len(users)} account con SPN: {', '.join(sorted(users)[:40])}",
            "Migrare gli account di servizio a gMSA o password >= 25 caratteri casuali con cifratura AES256.",
            "T1558.003 - Kerberoasting", "Credential Access",
        )
    for host, users in asrep_accounts.items():
        _push(
            host,
            "[NetExec] Account AS-REP Roastable (Pre-Authentication Disabilitata)",
            "high", 7.8, f"{len(users)} account: {', '.join(sorted(users)[:40])}",
            "Riabilitare Kerberos Pre-Authentication ('Do not require Kerberos preauthentication' OFF).",
            "T1558.004 - AS-REP Roasting", "Credential Access",
        )
    for host, rows in delegations.items():
        unconstrained = any(re.search(r"(?<![a-z-])unconstrained", r, re.IGNORECASE) for r in rows)
        _push(
            host,
            "[NetExec] Deleghe Kerberos Configurate in Active Directory" + (" (Unconstrained)" if unconstrained else ""),
            "high" if unconstrained else "low", 8.0 if unconstrained else 3.5, "\n".join(rows[:25]),
            "Rimuovere la Unconstrained Delegation, limitare la Constrained ai servizi necessari e marcare gli account privilegiati come 'sensitive and cannot be delegated'.",
            "T1558 - Steal or Forge Kerberos Tickets", "Privilege Escalation",
        )
    for host, computers in laps.items():
        _push(
            host,
            "[NetExec] Password LAPS Leggibili dall'Account di Audit",
            "high", 7.6, f"{len(computers)} computer: {', '.join(sorted(computers)[:40])} (password omesse)",
            "Limitare il diritto di lettura di ms-Mcs-AdmPwd / msLAPS-Password ai soli amministratori designati.",
            "T1555 - Credentials from Password Stores", "Credential Access",
        )
    for host, servers in enrollment.items():
        _push(
            host,
            "[NetExec] Certification Authority AD CS Presente",
            "info", 0.0, f"Enrollment: {', '.join(sorted(servers)[:10])}",
            "Verificare i template certificato (ESC1-ESC16) con uno strumento dedicato, ad esempio Certipy.",
            "T1649 - Steal or Forge Authentication Certificates",
        )
    for host, values in policy.items():
        weak = []
        if values.get("min_length", 99) < 8:
            weak.append(f"lunghezza minima {values['min_length']}")
        if values.get("lockout") == 0:
            weak.append("nessun blocco account")
        if weak:
            _push(
                host,
                "[NetExec] Password Policy di Dominio Debole",
                "medium", 5.5, ", ".join(weak),
                "Configurare lunghezza minima >= 12-14 caratteri e Account Lockout Threshold tra 5 e 10 tentativi.",
                "T1110 - Brute Force", "Credential Access", "CWE-521",
            )
    if pwned:
        _push(
            target,
            "[NetExec] Account di Audit con Privilegi di Amministratore Locale",
            "medium", 6.0, f"{len(pwned)} host: {', '.join(sorted(pwned)[:40])}",
            "Se l'account non dovrebbe essere amministratore di questi host, rimuoverlo dai gruppi locali e verificare il riuso di credenziali.",
            "T1078.002 - Valid Accounts: Domain Accounts", "Lateral Movement", "CWE-269",
        )
    return findings


def parse_netexec_hosts(raw_text: str) -> Dict[str, Dict[str, Any]]:
    """Hosts that answered, from the ``[*]`` banners."""
    hosts: Dict[str, Dict[str, Any]] = {}
    for raw_ln in (raw_text or "").splitlines():
        match = _NXC_LINE_RE.match(_ANSI_RE.sub("", raw_ln).strip())
        if not match or not match.group(4).startswith("[*]"):
            continue
        ip, port, name, rest = match.groups()
        entry = hosts.setdefault(ip, {"ip": ip, "hostname": "" if name == "None" else name, "os": "", "ports": []})
        if not entry["os"] and "(name:" in rest:
            entry["os"] = rest[3:].split("(name:")[0].strip()[:120]
        if all(p["port"] != int(port) for p in entry["ports"]):
            entry["ports"].append({
                "port": int(port), "protocol": "tcp", "state": "open",
                "service": {445: "microsoft-ds", 389: "ldap", 636: "ldaps", 5985: "winrm", 5986: "winrm", 3389: "rdp", 1433: "mssql", 22: "ssh"}.get(int(port), ""),
            })
    return hosts


def parse_enum4linux_ng_json(
    raw_json_str: str, target: str, authenticated: bool = False
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Parse enum4linux-ng -oJ output into structured summary & findings."""
    findings: List[Dict[str, Any]] = []
    open_shares: List[str] = []
    users_count = 0
    try:
        data = json.loads(raw_json_str or "{}")
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        return {"open_shares": [], "users_count": 0, "error": "output non valido"}, []

    shares = data.get("shares") or {}
    if isinstance(shares, dict):
        for sname, sinfo in shares.items():
            if not isinstance(sinfo, dict) or sname.upper() == "IPC$":
                continue
            if authenticated and (sname.upper() in _DEFAULT_SHARES or _ADMIN_SHARE_RE.match(sname)):
                continue
            access = sinfo.get("access")
            if isinstance(access, dict):
                # "mapping: ok" alone only says that the share exists
                readable, writable = str(access.get("listing") or "").lower() == "ok", False
            else:
                txt = str(access or "").lower()
                writable = bool(sinfo.get("write") or "write" in txt)
                readable = bool(sinfo.get("read") or writable or "read" in txt)
            if readable:
                open_shares.append(sname)
                who = "con l'account di audit" if authenticated else "senza credenziali"
                findings.append({
                    "host": target,
                    "port": 445,
                    "protocol": "tcp",
                    "service": "smb",
                    "title": f"[Enum4linux-ng] Share Aperta: {sname} ({'WRITE' if writable else 'READ'})",
                    "severity": "high" if writable else ("info" if authenticated else "medium"),
                    "cvss": 7.5 if writable else (0.0 if authenticated else 5.3),
                    "cve_ids": "",
                    "cwe_id": "CWE-284",
                    "source_engine": "enum4linux_ng",
                    "description": f"La share di rete '{sname}' è accessibile {who} durante enumerazione SMB.",
                    "evidence": json.dumps({sname: sinfo}, ensure_ascii=False)[:450],
                    "remediation": f"Limitare le ACL di '{sname}' ai soli gruppi autorizzati e disabilitare accesso Guest.",
                    "mitre_tactic": "Discovery",
                    "mitre_technique": "T1135 - Network Share Discovery",
                })

    users = data.get("users") or {}
    if isinstance(users, dict) and users:
        users_count = len(users)
        if not authenticated:  # any domain user can list the others: only the anonymous case is a weakness
            names = [str((u.get("username") if isinstance(u, dict) else "") or rid) for rid, u in users.items()]
            findings.append({
                "host": target,
                "port": 445,
                "protocol": "tcp",
                "service": "smb",
                "title": f"[Enum4linux-ng] Enumerazione Utenti via Null Session / RID ({users_count} utenti)",
                "severity": "medium",
                "cvss": 5.0,
                "cve_ids": "",
                "cwe_id": "CWE-200",
                "source_engine": "enum4linux_ng",
                "description": "Gli account locali/dominio risultano enumerabili senza credenziali elevate via RPC/SMB.",
                "evidence": f"Utenti rilevati: {', '.join(names[:10])}",
                "remediation": "Impostare RestrictAnonymous=1 / 'Network access: Do not allow anonymous enumeration of SAM accounts'.",
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1087 - Account Discovery",
            })

    legacy = data.get("password_policy") if isinstance(data.get("password_policy"), dict) else {}
    pol = data.get("policy") if isinstance(data.get("policy"), dict) else {}

    def _section(name: str) -> Dict[str, Any]:
        sec = pol.get(name)
        return sec if isinstance(sec, dict) else {}

    min_len = _policy_number(legacy.get("min_pw_length", _section("Domain password information").get("Minimum password length")))
    lockout = _policy_number(legacy.get("lockout_threshold", _section("Domain lockout information").get("Lockout threshold")))
    if (min_len is not None and min_len < 8) or lockout == 0:
        shown = {"min_password_length": min_len, "lockout_threshold": lockout}
        findings.append({
            "host": target,
            "port": 445,
            "protocol": "tcp",
            "service": "smb",
            "title": "[Enum4linux-ng] Password Policy Debole (Lunghezza Min / Lockout)",
            "severity": "medium",
            "cvss": 5.5,
            "cve_ids": "",
            "cwe_id": "CWE-521",
            "source_engine": "enum4linux_ng",
            "description": "La password policy consente password corte o non applica blocco tentativi (Account Lockout=0).",
            "evidence": json.dumps(shown),
            "remediation": "Configurare lunghezza minima >= 12-14 caratteri e Account Lockout Threshold = 5 tentativi.",
            "mitre_tactic": "Credential Access",
            "mitre_technique": "T1110 - Brute Force",
        })

    return {"open_shares": open_shares, "users_count": users_count}, findings


MAX_GRAPH_MEMBERS = 500


def _graph_limit_bytes() -> int:
    try:
        mb = int(os.environ.get("URIELSCAN_MAX_GRAPH_MB", "256"))
    except ValueError:
        mb = 256
    return max(16, min(mb, 4096)) * 1024 * 1024


def _read_graph_files(raw_bytes: bytes, filename: str) -> List[Tuple[str, Any]]:
    """Parsed JSON documents of an upload (.zip or .json), within fixed limits. Raises ValueError if unusable."""
    texts: List[Tuple[str, bytes]] = []
    if raw_bytes[:2] == b"PK" or (filename or "").lower().endswith(".zip"):
        budget = _graph_limit_bytes()
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
                members = [m for m in zf.infolist() if m.filename.lower().endswith(".json")]
                if len(members) > MAX_GRAPH_MEMBERS:
                    raise ValueError(f"Archivio con troppi file ({len(members)}, massimo {MAX_GRAPH_MEMBERS}).")
                for m in members:
                    # The declared size can lie: count what really comes out
                    with zf.open(m) as fh:
                        blob = fh.read(budget + 1)
                    if len(blob) > budget:
                        raise ValueError("Archivio troppo grande una volta decompresso (limite URIELSCAN_MAX_GRAPH_MB).")
                    budget -= len(blob)
                    texts.append((m.filename, blob))
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, OSError) as exc:
            raise ValueError("Archivio ZIP non valido, cifrato o danneggiato.") from exc
        except Exception as exc:
            if isinstance(exc, ValueError):
                raise
            raise ValueError("Archivio ZIP non valido.") from exc
    else:
        texts.append((filename or "upload.json", raw_bytes))

    docs: List[Tuple[str, Any]] = []
    for name, blob in texts:
        try:
            docs.append((name, json.loads(blob.decode("utf-8-sig", errors="replace"))))  # SharpHound writes a BOM
        except (ValueError, RecursionError):
            continue
    if not docs:
        raise ValueError("Il file non contiene JSON valido.")
    return docs


def _load_bh_json_entries(raw_bytes: bytes, filename: str) -> List[Tuple[str, List[Dict[str, Any]]]]:
    """Extract (section_type, records) pairs from BloodHound .zip or raw .json."""
    out: List[Tuple[str, List[Dict[str, Any]]]] = []
    for fname, obj in _read_graph_files(raw_bytes, filename):
        if isinstance(obj, dict) and isinstance(obj.get("data"), list):
            meta = obj.get("meta") if isinstance(obj.get("meta"), dict) else {}
            out.append((str(meta.get("type") or fname).lower(), [r for r in obj["data"] if isinstance(r, dict)]))
        elif isinstance(obj, list):
            out.append((fname.lower(), [r for r in obj if isinstance(r, dict)]))
    if not any(any(k in r for k in ("Properties", "ObjectIdentifier", "Aces")) for _, recs in out for r in recs):
        raise ValueError("Il file non contiene dati BloodHound/SharpHound riconoscibili.")
    return out


# Principals that hold control of the domain by design: Domain/Enterprise/Schema Admins, Domain Controllers,
# Enterprise (read-only) DCs, Key Admins, BUILTIN\Administrators, SYSTEM, Creator Owner
_TIER0_SID_SUFFIXES = ("-512", "-516", "-518", "-519", "-521", "-498", "-526", "-527", "S-1-5-32-544", "S-1-5-18", "S-1-5-9", "S-1-3-0")
_CONTROL_RIGHTS = {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "AllExtendedRights", "AddMember"}


def analyze_bloodhound_archive(
    raw_bytes: bytes,
    filename: str = "bloodhound.zip",
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Native BloodHound/SharpHound analyzer: detects delegation, ASREP, Kerberoast, dangerous ACLs & hygiene.

    Raises ValueError when the file is not a usable BloodHound export.
    """
    sections = _load_bh_json_entries(raw_bytes, filename)
    findings: List[Dict[str, Any]] = []
    unconstrained: List[str] = []
    asrep_users: List[str] = []
    kerb_admins: List[str] = []
    pwd_never_exp: List[str] = []
    dangerous_acls: List[str] = []
    domain_admins: List[str] = []
    domain_name = "AD-DOMAIN"

    names: Dict[str, str] = {}
    for _, recs in sections:
        for r in recs:
            props = r.get("Properties") if isinstance(r.get("Properties"), dict) else {}
            if r.get("ObjectIdentifier") and props.get("name"):
                names[str(r["ObjectIdentifier"])] = str(props["name"])

    for sec_name, recs in sections:
        for r in recs:
            props = r.get("Properties") or {}
            if not isinstance(props, dict):
                props = {}
            name = str(props.get("name") or r.get("Name") or r.get("ObjectIdentifier") or "UNKNOWN")
            if props.get("domain") and domain_name == "AD-DOMAIN":
                domain_name = str(props["domain"])
            enabled = props.get("enabled", True)

            # Computers checks
            if "computer" in sec_name or "operatingsystem" in props:
                is_dc = bool(props.get("isdc")) or str(r.get("PrimaryGroupSID") or "").endswith(("-516", "-521"))
                if props.get("unconstraineddelegation") and not is_dc and enabled is not False:
                    unconstrained.append(name)

            # Users checks
            elif "user" in sec_name or "dontreqpreauth" in props or "hasspn" in props:
                if props.get("dontreqpreauth") and enabled is not False:
                    asrep_users.append(name)
                if props.get("hasspn") and props.get("admincount") and enabled is not False and "krbtgt" not in name.lower():
                    kerb_admins.append(name)
                if props.get("pwdneverexpires") and enabled is not False:
                    pwd_never_exp.append(name)

            # Domain Admins group size
            if "group" in sec_name and "DOMAIN ADMINS@" in name.upper():
                members = r.get("Members") or []
                if isinstance(members, list):
                    domain_admins.extend(str(m.get("ObjectIdentifier") or m.get("MemberId") or "") for m in members if isinstance(m, dict))

            # Dangerous ACE / ACL edges targeting high-value objects (Domains, GPOs, Domain Admins, Computers)
            aces = r.get("Aces") or []
            if isinstance(aces, list) and (
                "domain" in sec_name or "gpo" in sec_name or "DOMAIN ADMINS@" in name.upper() or props.get("highvalue")
            ):
                by_principal: Dict[str, Set[str]] = {}
                for ace in aces:
                    if isinstance(ace, dict):
                        prin = str(ace.get("PrincipalSID") or ace.get("PrincipalName") or "")
                        if prin and not prin.endswith(_TIER0_SID_SUFFIXES):
                            by_principal.setdefault(prin, set()).add(str(ace.get("RightName") or ""))
                for prin, rights in by_principal.items():
                    bad = sorted(rights & _CONTROL_RIGHTS)
                    # DCSync needs both rights: one alone (common for sync accounts) is harmless
                    if {"GetChanges", "GetChangesAll"} <= rights:
                        bad.append("DCSync")
                    if bad:
                        label = f"{names[prin]} ({prin})" if prin in names else prin
                        dangerous_acls.append(f"{label} --[{', '.join(bad)}]--> {name}")

    if unconstrained:
        findings.append({
            "host": domain_name,
            "port": 389,
            "protocol": "tcp",
            "service": "ldap",
            "title": f"[BloodHound AD] Unconstrained Delegation su Host non-DC ({len(unconstrained)})",
            "severity": "critical",
            "cvss": 9.4,
            "cve_ids": "",
            "cwe_id": "CWE-269",
            "source_engine": "bloodhound",
            "description": "Computer non-DC con Unconstrained Delegation possono catturare TGT Kerberos (inclusi Domain Admin) in memoria.",
            "evidence": ", ".join(unconstrained[:12]),
            "remediation": "Disabilitare 'Trusted for delegation' sugli host non-DC o migrare a Constrained / Resource-Based Constrained Delegation.",
            "mitre_tactic": "Privilege Escalation",
            "mitre_technique": "T1558 - Steal or Forge Kerberos Tickets",
        })

    if dangerous_acls:
        findings.append({
            "host": domain_name,
            "port": 389,
            "protocol": "tcp",
            "service": "ldap",
            "title": f"[BloodHound AD] ACL Critiche su Oggetti High-Value / DCSync ({len(dangerous_acls)})",
            "severity": "critical",
            "cvss": 9.3,
            "cve_ids": "",
            "cwe_id": "CWE-732",
            "source_engine": "bloodhound",
            "description": "Permessi AD eccessivi (GenericAll/WriteDacl/WriteOwner/DCSync) consentono escalation verso Domain Admin.",
            "evidence": "\n".join(dangerous_acls[:15]),
            "remediation": "Revisionare le ACL sugli oggetti sensibili, rimuovere deleghe non essenziali e proteggere gli account nel gruppo Protected Users.",
            "mitre_tactic": "Privilege Escalation",
            "mitre_technique": "T1098 - Account Manipulation",
        })

    if kerb_admins:
        findings.append({
            "host": domain_name,
            "port": 88,
            "protocol": "tcp",
            "service": "kerberos",
            "title": f"[BloodHound AD] Account Privilegiati Kerberoastable ({len(kerb_admins)})",
            "severity": "high",
            "cvss": 8.0,
            "cve_ids": "",
            "cwe_id": "CWE-522",
            "source_engine": "bloodhound",
            "description": "Account con flag AdminCount e SPN impostato espongono ticket TGS crackabili offline.",
            "evidence": ", ".join(kerb_admins[:15]),
            "remediation": "Rimuovere SPN non necessari da account admin o migrare a Group Managed Service Accounts (gMSA).",
            "mitre_tactic": "Credential Access",
            "mitre_technique": "T1558.003 - Kerberoasting",
        })

    if asrep_users:
        findings.append({
            "host": domain_name,
            "port": 88,
            "protocol": "tcp",
            "service": "kerberos",
            "title": f"[BloodHound AD] Utenti AS-REP Roastable ({len(asrep_users)})",
            "severity": "high",
            "cvss": 7.6,
            "cve_ids": "",
            "cwe_id": "CWE-287",
            "source_engine": "bloodhound",
            "description": "Account con Kerberos Pre-Authentication disabilitata (DontReqPreAuth=True).",
            "evidence": ", ".join(asrep_users[:15]),
            "remediation": "Abilitare Kerberos Pre-Authentication per tutti gli utenti interessati.",
            "mitre_tactic": "Credential Access",
            "mitre_technique": "T1558.004 - AS-REP Roasting",
        })

    if len(pwd_never_exp) > 0:
        findings.append({
            "host": domain_name,
            "port": 389,
            "protocol": "tcp",
            "service": "ldap",
            "title": f"[BloodHound AD] Account Attivi con Password Never Expires ({len(pwd_never_exp)})",
            "severity": "medium",
            "cvss": 5.0,
            "cve_ids": "",
            "cwe_id": "CWE-262",
            "source_engine": "bloodhound",
            "description": "Account abilitati con scadenza password disattivata aumentano l'esposizione di credenziali datate.",
            "evidence": ", ".join(pwd_never_exp[:15]),
            "remediation": "Applicare rotazione periodica o password lunghe con MFA + monitoraggio compromissione.",
            "mitre_tactic": "Persistence",
            "mitre_technique": "T1078 - Valid Accounts",
        })

    summary = {
        "domain": domain_name,
        "unconstrained_delegation": len(unconstrained),
        "dangerous_acls": len(dangerous_acls),
        "kerberoastable_admins": len(kerb_admins),
        "asrep_roastable": len(asrep_users),
        "pwd_never_expires": len(pwd_never_exp),
        "domain_admins_count": len(domain_admins),
    }
    return summary, findings


def _azurehound_items(raw_bytes: bytes, filename: str) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for _, doc in _read_graph_files(raw_bytes, filename):
        rows = doc.get("data") if isinstance(doc, dict) else doc
        if isinstance(rows, list):
            items.extend(r for r in rows if isinstance(r, dict))
    if not any(str(i.get("kind") or "").upper().startswith("AZ") for i in items):
        raise ValueError("Il file non contiene dati AzureHound riconoscibili.")
    return items


def _role_id(value: Any) -> str:
    """Role references come as a GUID or as a path ending with it, usually uppercase."""
    return str(value or "").rstrip("/").rsplit("/", 1)[-1].lower()


def analyze_azurehound_json(
    raw_bytes: bytes,
    filename: str = "azurehound.json",
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Native AzureHound Entra ID analyzer for Global Admins, high-risk Graph permissions & privileged guests.

    Raises ValueError when the file is not a usable AzureHound export.
    """
    items = _azurehound_items(raw_bytes, filename)
    tenant_name = "Entra-ID"
    names: Dict[str, str] = {}
    guests: Dict[str, str] = {}
    microsoft_apps: Set[str] = set()
    role_templates: Dict[str, str] = {}

    # First pass: names and roles, since assignments only carry ids
    for item in items:
        data = item.get("data") if isinstance(item.get("data"), dict) else item
        kind = str(item.get("kind") or "").lower()
        if data.get("tenantId") and tenant_name == "Entra-ID":
            tenant_name = str(data["tenantId"])
        oid = str(data.get("id") or "").lower()
        if kind == "aztenant" and data.get("displayName"):
            tenant_name = str(data["displayName"])
        if not oid:
            continue
        label = str(data.get("userPrincipalName") or data.get("displayName") or "")
        if label:
            names.setdefault(oid, label)
        if kind == "azrole":
            role_templates[oid] = str(data.get("templateId") or oid).lower()
        elif kind == "azuser" and str(data.get("userType") or "").lower() == "guest" and data.get("accountEnabled", True):
            guests[oid] = label or oid
        elif kind == "azserviceprincipal" and str(data.get("appOwnerOrganizationId") or "").lower() == _MICROSOFT_TENANT:
            microsoft_apps.add(oid)

    global_admins: Dict[str, str] = {}
    risky_apps: Dict[str, None] = {}
    privileged_guests: Dict[str, str] = {}

    for item in items:
        kind = str(item.get("kind") or "").lower()
        data = item.get("data") if isinstance(item.get("data"), dict) else item

        if kind in ("azroleassignment", "azglobaladmin"):
            rows = data.get("roleAssignments") if isinstance(data.get("roleAssignments"), list) else [data]
            for row in rows:
                if not isinstance(row, dict):
                    continue
                rid = _role_id(row.get("roleDefinitionId") or data.get("roleDefinitionId"))
                rid = role_templates.get(rid, rid)
                rname = str(row.get("roleName") or data.get("roleName") or "").lower()
                principal = row.get("principal") if isinstance(row.get("principal"), dict) else {}
                pid = str(row.get("principalId") or data.get("principalId") or "").lower()
                pname = str(
                    names.get(pid) or row.get("principalDisplayName") or data.get("principalDisplayName")
                    or principal.get("displayName") or pid or "principal"
                )
                key = pid or pname
                if rid == _GLOBAL_ADMIN_ROLE or "global administrator" in rname:
                    global_admins[key] = pname
                if pid in guests and rid and rid not in _BENIGN_ENTRA_ROLES:
                    privileged_guests[pid] = guests[pid]

        elif kind == "azapproleassignment" or data.get("permissionName"):
            perm = _HIGH_RISK_GRAPH_ROLES.get(str(data.get("appRoleId") or "").lower(), "")
            named = str(data.get("permissionName") or data.get("roleValue") or "")
            if not perm and named.lower() in _HIGH_RISK_GRAPH_NAMES:
                perm = named
            pid = str(data.get("principalId") or "").lower()
            if perm and pid not in microsoft_apps:
                app_lbl = str(data.get("principalDisplayName") or data.get("appDisplayName") or names.get(pid) or data.get("appId") or "ServicePrincipal")
                risky_apps[f"{app_lbl} -> {perm}"] = None

        elif kind == "azuser" and data.get("isPrivileged") and str(data.get("userType") or "").lower() == "guest" and data.get("accountEnabled", True):
            label = str(data.get("userPrincipalName") or data.get("displayName") or "Guest")
            privileged_guests[str(data.get("id") or label).lower()] = label

    findings: List[Dict[str, Any]] = []
    if len(global_admins) > 5:
        findings.append({
            "host": tenant_name,
            "port": 443,
            "protocol": "api",
            "service": "entra-id",
            "title": f"[AzureHound] Numero Eccessivo di Global Administrator ({len(global_admins)})",
            "severity": "high",
            "cvss": 7.8,
            "cve_ids": "",
            "cwe_id": "CWE-269",
            "source_engine": "azurehound",
            "description": "Oltre 5 Global Administrator permanenti aumentano drasticamente la superficie di compromissione tenant Entra ID.",
            "evidence": ", ".join(list(global_admins.values())[:15]),
            "remediation": "Ridurre i Global Admin permanenti (<= 2-4) e adottare Privileged Identity Management (PIM) Just-In-Time + MFA FIDO2.",
            "mitre_tactic": "Privilege Escalation",
            "mitre_technique": "T1078.004 - Cloud Accounts",
        })

    if risky_apps:
        findings.append({
            "host": tenant_name,
            "port": 443,
            "protocol": "api",
            "service": "entra-id",
            "title": f"[AzureHound] App / Service Principal con Permessi MS Graph Critici ({len(risky_apps)})",
            "severity": "critical",
            "cvss": 9.1,
            "cve_ids": "",
            "cwe_id": "CWE-269",
            "source_engine": "azurehound",
            "description": "Service Principal con permessi di scrittura ruoli/directory su Microsoft Graph consentono takeover del tenant.",
            "evidence": "\n".join(list(risky_apps)[:15]),
            "remediation": "Rimuovere RoleManagement.ReadWrite.Directory / AppRoleAssignment.ReadWrite.All o proteggere rigorosamente gli Owner dell'app.",
            "mitre_tactic": "Privilege Escalation",
            "mitre_technique": "T1098.003 - Additional Cloud Roles",
        })

    if privileged_guests:
        findings.append({
            "host": tenant_name,
            "port": 443,
            "protocol": "api",
            "service": "entra-id",
            "title": f"[AzureHound] Account Guest B2B Privilegiati in Entra ID ({len(privileged_guests)})",
            "severity": "high",
            "cvss": 7.5,
            "cve_ids": "",
            "cwe_id": "CWE-284",
            "source_engine": "azurehound",
            "description": "Account esterni Guest con privilegi amministrativi nel tenant.",
            "evidence": ", ".join(list(privileged_guests.values())[:10]),
            "remediation": "Revocare ruoli privilegiati a utenti esterni B2B o applicare Conditional Access + Access Reviews periodici.",
            "mitre_tactic": "Initial Access",
            "mitre_technique": "T1078.004 - Cloud Accounts",
        })

    summary = {
        "tenant": tenant_name,
        "global_admins": len(global_admins),
        "risky_graph_apps": len(risky_apps),
        "privileged_guests": len(privileged_guests),
    }
    return summary, findings


DEFAULT_RESPONDER_PROTOCOLS: Dict[str, bool] = {
    "llmnr": True,
    "nbns": True,
    "mdns": True,
    "smb": True,
    "http": True,
    "https": True,
    "ldap": True,
    "sql": True,
    "ftp": True,
    "dns": True,
}

DEFAULT_RESPONDER_OPTIONS: Dict[str, bool] = {
    "wpad": False,
    "force_wpad_auth": False,
    "basic_auth": False,
    "dhcp": False,
}

_RESPONDER_LOCK = threading.RLock()  # re-entrant: the status snapshot is also taken while holding it
_RESPONDER_STATE: Dict[str, Any] = {
    "running": False,
    "mode": "passive",
    "interface": "all",
    "bind_ip": "0.0.0.0",
    "protocols": dict(DEFAULT_RESPONDER_PROTOCOLS),
    "options": dict(DEFAULT_RESPONDER_OPTIONS),
    "started_at": "",
    "started_ts": 0.0,
    "hosts_seen": [],
    "protocols_seen": [],
    "packets_count": 0,
    "logs": [],
    "error": "",
    "stop_event": None,
    "proc": None,
}


def list_network_interfaces() -> List[Dict[str, str]]:
    """Enumerate available local IPv4 network interfaces for Responder binding."""
    items: List[Dict[str, str]] = [
        {"name": "all", "ip": "0.0.0.0", "label": "All Interfaces (0.0.0.0)"}
    ]
    seen_ips: Set[str] = {"0.0.0.0", "127.0.0.1"}

    try:
        if platform.system() == "Windows":
            proc = subprocess.run(
                ["ipconfig"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=5,
            )
            raw = proc.stdout.decode("utf-8", errors="ignore")
            cur_adapter = "Interface"
            for line in raw.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                if not line[0].isspace() and stripped.endswith(":"):
                    header = stripped[:-1].strip()
                    header = re.sub(
                        r"^(?:Ethernet adapter|Wireless LAN adapter|Unknown adapter|Tunnel adapter|Scheda LAN wireless|Scheda Ethernet|Scheda Unknown|Scheda tunnel)\s+",
                        "",
                        header,
                        flags=re.IGNORECASE,
                    ).strip()
                    cur_adapter = header or stripped[:-1].strip()
                    continue
                m = re.search(r"(?:IPv4|Indirizzo IPv4)[^:]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", stripped, re.IGNORECASE)
                if m:
                    ip = m.group(1)
                    if ip not in seen_ips:
                        seen_ips.add(ip)
                        items.append({"name": cur_adapter, "ip": ip, "label": f"{cur_adapter} ({ip})"})
        else:
            proc = subprocess.run(
                ["ip", "-4", "-o", "addr", "show"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=5,
            )
            raw = proc.stdout.decode("utf-8", errors="ignore")
            for line in raw.splitlines():
                m = re.search(r"^\d+:\s+([^\s:]+)\s+inet\s+(\d{1,3}(?:\.\d{1,3}){3})/", line.strip())
                if m:
                    iface, ip = m.group(1), m.group(2)
                    if ip not in seen_ips:
                        seen_ips.add(ip)
                        items.append({"name": iface, "ip": ip, "label": f"{iface} ({ip})"})
    except Exception:
        pass

    return items


def _append_responder_log(level: str, msg: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S")
    with _RESPONDER_LOCK:
        logs = _RESPONDER_STATE["logs"]
        logs.append({"time": ts, "level": level, "msg": msg})
        if len(logs) > 300:
            del logs[:-300]


def get_responder_session_status() -> Dict[str, Any]:
    """Return a JSON-safe snapshot of the standalone live Responder listener."""
    with _RESPONDER_LOCK:
        running = bool(_RESPONDER_STATE["running"])
        started_ts = float(_RESPONDER_STATE["started_ts"] or 0.0)
        elapsed = int(max(0.0, time.monotonic() - started_ts)) if (running and started_ts > 0.0) else 0
        return {
            "running": running,
            "mode": _RESPONDER_STATE["mode"],
            "interface": _RESPONDER_STATE["interface"],
            "bind_ip": _RESPONDER_STATE["bind_ip"],
            "protocols": dict(_RESPONDER_STATE["protocols"]),
            "options": dict(_RESPONDER_STATE["options"]),
            "started_at": _RESPONDER_STATE["started_at"],
            "elapsed_sec": elapsed,
            "hosts_seen": list(_RESPONDER_STATE["hosts_seen"]),
            "protocols_seen": list(_RESPONDER_STATE["protocols_seen"]),
            "packets_count": int(_RESPONDER_STATE["packets_count"]),
            "logs": list(_RESPONDER_STATE["logs"]),
            "error": _RESPONDER_STATE["error"],
        }


def start_responder_session(
    mode: str = "passive",
    active_authorized: bool = False,
    interface: str = "all",
    bind_ip: str = "0.0.0.0",
    protocols: Optional[Dict[str, bool]] = None,
    options: Optional[Dict[str, bool]] = None,
    max_duration_min: int = 60,
) -> Dict[str, Any]:
    """Start standalone live Responder / passive UDP broadcast listener independently of scans.

    Active mode needs an explicit interface, writes a private Responder.conf so that only the poisoners and
    servers the user chose are started, and always stops by itself after ``max_duration_min`` (default 60).
    """
    m = (mode or "passive").strip().lower()
    if m not in ("passive", "active"):
        raise ValueError("Modalità Responder non valida (usa 'passive' o 'active').")
    if m == "active" and not active_authorized:
        raise ValueError("Responder Active Mode richiede l'esplicita conferma di autorizzazione del cliente.")

    merged_protos = dict(DEFAULT_RESPONDER_PROTOCOLS)
    if isinstance(protocols, dict):
        for k in DEFAULT_RESPONDER_PROTOCOLS:
            if k in protocols:
                merged_protos[k] = bool(protocols[k])

    merged_opts = dict(DEFAULT_RESPONDER_OPTIONS)
    if isinstance(options, dict):
        for k in DEFAULT_RESPONDER_OPTIONS:
            if k in options:
                merged_opts[k] = bool(options[k])

    if m == "passive" and not any(merged_protos.get(k) for k in ("llmnr", "nbns", "mdns")):
        raise ValueError("Abilita almeno un protocollo broadcast (LLMNR, NBT-NS o mDNS).")

    with _RESPONDER_LOCK:
        if _RESPONDER_STATE["running"]:
            return get_responder_session_status()

    iface_clean = (interface or "all").strip()
    bind_clean = (bind_ip or "0.0.0.0").strip()
    try:
        socket.inet_aton(bind_clean)
    except OSError:
        bind_clean = "0.0.0.0"
    duration_min = max(1, min(int(max_duration_min or 60), 480))

    resp_home: Optional[Path] = None
    if m == "active":
        # An interface is mandatory: Responder would otherwise poison every network this host is attached to
        if iface_clean in ("", "all") or not _IFACE_RE.match(iface_clean):
            raise ValueError("Active Mode richiede un'interfaccia di rete esplicita (non 'all').")
        resp_home = _responder_home()
        if not resp_home:
            raise RuntimeError("Installazione Responder non trovata su questo host (Active Mode richiede Responder su Linux/root; usa Passive Mode su Windows).")
        _require_root_for_active()

    stop_evt = threading.Event()
    now_iso = datetime.now(timezone.utc).isoformat()
    with _RESPONDER_LOCK:
        if _RESPONDER_STATE["running"]:  # another request got here first
            return get_responder_session_status()
        _RESPONDER_STATE.update({
            "running": True,
            "mode": m,
            "interface": iface_clean,
            "bind_ip": bind_clean,
            "protocols": merged_protos,
            "options": merged_opts,
            "started_at": now_iso,
            "started_ts": time.monotonic(),
            "hosts_seen": [],
            "protocols_seen": [],
            "packets_count": 0,
            "logs": [],
            "error": "",
            "stop_event": stop_evt,
            "proc": None,
        })

    if m == "active" and resp_home:
        work = Path(tempfile.mkdtemp(prefix="uriel_responder_"))
        try:
            private = _build_responder_tree(resp_home, work, merged_protos, merged_opts)
        except Exception:
            with _RESPONDER_LOCK:
                _RESPONDER_STATE["running"] = False
            shutil.rmtree(work, ignore_errors=True)
            raise
        cli_cmd = [sys.executable, str(private / "Responder.py"), "-I", iface_clean]
        # WPAD and forced authentication coerce credentials: only on an explicit opt-in
        if merged_opts.get("wpad"):
            cli_cmd.append("-w")
        if merged_opts.get("force_wpad_auth"):
            cli_cmd.append("-F")
        if merged_opts.get("basic_auth"):
            cli_cmd.append("-b")
        if merged_opts.get("dhcp"):
            cli_cmd.append("-d")
        proto_summary = ", ".join(f"{k.upper()}={'On' if v else 'Off'}" for k, v in merged_protos.items())
        _append_responder_log("WARN", f"[AUTHORIZED ACTIVE] Responder su {iface_clean}, stop automatico dopo {duration_min} min.")
        _append_responder_log("INFO", f"[Responder.conf] {proto_summary}")
        threading.Thread(target=_responder_watchdog, args=(stop_evt, duration_min * 60), daemon=True).start()

        def _active_worker() -> None:
            proc = None
            try:
                proc = subprocess.Popen(
                    cli_cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    cwd=str(private),
                    env=isolated_env(work / "env"),
                    start_new_session=(os.name != "nt"),
                )
                with _RESPONDER_LOCK:
                    _RESPONDER_STATE["proc"] = proc
                if proc.stdout:
                    for raw_ln in iter(proc.stdout.readline, ""):
                        if stop_evt.is_set():
                            break
                        ln = raw_ln.rstrip()
                        if ln:
                            _append_responder_log("INFO", ln)
                            ip_m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", ln)
                            if ip_m:
                                with _RESPONDER_LOCK:
                                    if ip_m.group(1) not in _RESPONDER_STATE["hosts_seen"]:
                                        _RESPONDER_STATE["hosts_seen"].append(ip_m.group(1))
                                    _RESPONDER_STATE["packets_count"] += 1
            except Exception as exc:
                with _RESPONDER_LOCK:
                    _RESPONDER_STATE["error"] = str(exc)
                _append_responder_log("ERROR", f"Responder Active error: {exc}")
            finally:
                if proc and proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=3)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                with _RESPONDER_LOCK:
                    if _RESPONDER_STATE.get("stop_event") is stop_evt:
                        _RESPONDER_STATE["running"] = False
                        _RESPONDER_STATE["proc"] = None
                shutil.rmtree(work, ignore_errors=True)

        threading.Thread(target=_active_worker, daemon=True).start()
        return get_responder_session_status()

    passive_specs = [
        spec
        for key, spec in (
            ("llmnr", (5355, "LLMNR", "224.0.0.252")),
            ("nbns", (137, "NBT-NS", "")),
            ("mdns", (5353, "mDNS", "224.0.0.251")),
        )
        if merged_protos.get(key)
    ]
    disabled_protos = [k.upper() for k, v in merged_protos.items() if not v]
    _append_responder_log(
        "INFO",
        f"[PASSIVE LISTENER] Binding {', '.join(f'UDP/{p} ({lbl})' for p, lbl, _ in passive_specs)} on {iface_clean} ({bind_clean}) — zero packets sent..."
        + (f" | Disabled: {', '.join(disabled_protos)}" if disabled_protos else ""),
    )

    def _passive_worker() -> None:
        sock_map: Dict[socket.socket, Tuple[int, str]] = {}
        try:
            for port, proto_lbl, mcast_ip in passive_specs:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind((bind_clean, port))
                    if mcast_ip:
                        try:
                            mreq = struct.pack("4s4s", socket.inet_aton(mcast_ip), socket.inet_aton(bind_clean))
                            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                        except OSError:
                            pass
                    sock.setblocking(False)
                    sock_map[sock] = (port, proto_lbl)
                except OSError as exc:
                    _append_responder_log("WARN", f"UDP/{port} ({proto_lbl}) unavailable on {bind_clean}: {exc}")

            if sock_map:
                bound_desc = ", ".join(f"{p}/{lbl}" for p, lbl in sock_map.values())
                _append_responder_log("INFO", f"Listening passively on {bound_desc}. Waiting for LAN broadcast queries...")
            else:
                _append_responder_log("WARN", "No UDP broadcast ports could be bound (check permissions or port conflicts).")

            while not stop_evt.is_set():
                if not sock_map:
                    stop_evt.wait(0.5)
                    continue
                try:
                    readable, _, _ = select.select(list(sock_map.keys()), [], [], 0.5)
                except Exception:
                    stop_evt.wait(0.5)
                    continue
                for s in readable:
                    port, proto_lbl = sock_map[s]
                    try:
                        data, addr = s.recvfrom(4096)
                        src_ip = addr[0]
                        is_new_host = False
                        with _RESPONDER_LOCK:
                            _RESPONDER_STATE["packets_count"] += 1
                            if src_ip not in _RESPONDER_STATE["hosts_seen"]:
                                _RESPONDER_STATE["hosts_seen"].append(src_ip)
                                is_new_host = True
                            if proto_lbl not in _RESPONDER_STATE["protocols_seen"]:
                                _RESPONDER_STATE["protocols_seen"].append(proto_lbl)
                        tag = "WARN" if is_new_host else "INFO"
                        _append_responder_log(tag, f"[{proto_lbl}:{port}] {src_ip}:{addr[1]} -> {len(data)}B broadcast query (passive, 0 spoofing)")
                    except OSError:
                        continue
        finally:
            for s in sock_map:
                try:
                    s.close()
                except Exception:
                    pass
            with _RESPONDER_LOCK:
                if _RESPONDER_STATE.get("stop_event") is stop_evt:
                    _RESPONDER_STATE["running"] = False

    threading.Thread(target=_responder_watchdog, args=(stop_evt, duration_min * 60), daemon=True).start()
    threading.Thread(target=_passive_worker, daemon=True).start()
    return get_responder_session_status()


def stop_responder_session() -> Dict[str, Any]:
    """Stop the standalone live Responder / passive UDP broadcast listener."""
    with _RESPONDER_LOCK:
        stop_evt = _RESPONDER_STATE.get("stop_event")
        proc = _RESPONDER_STATE.get("proc")
        was_running = bool(_RESPONDER_STATE.get("running"))
        if stop_evt is not None:
            stop_evt.set()
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass
        _RESPONDER_STATE["running"] = False
    if was_running:
        _append_responder_log("INFO", "Responder listener stopped by user.")
    return get_responder_session_status()



def _responder_watchdog(stop_evt: "threading.Event", seconds: float) -> None:
    if not stop_evt.wait(seconds):
        stop_evt.set()
        _append_responder_log("INFO", f"Durata massima raggiunta ({int(seconds // 60)} min): listener fermato.")


_RESP_CONF_POISONERS = {"llmnr": "LLMNR", "nbns": "NBTNS", "mdns": "MDNS"}
_RESP_CONF_SERVERS = {"smb": "SMB", "http": "HTTP", "https": "HTTPS", "ldap": "LDAP", "sql": "SQL", "ftp": "FTP", "dns": "DNS"}


def _build_responder_tree(resp_home: Path, work: Path, protocols: Dict[str, bool], options: Dict[str, bool]) -> Path:
    """Copy the Responder install and rewrite its conf so only the chosen poisoners/servers start.

    Responder reads Responder.conf from its own folder, so a private copy is the only way to disable a protocol
    without touching the shared install.
    """
    private = work / "responder"
    shutil.copytree(resp_home, private)
    conf = private / "Responder.conf"
    toggles = {name: ("On" if protocols.get(key) else "Off") for key, name in _RESP_CONF_POISONERS.items()}
    toggles.update({name: ("On" if protocols.get(key) else "Off") for key, name in _RESP_CONF_SERVERS.items()})
    # WPAD is served by the HTTP server; keep it off unless both HTTP and the wpad option are set
    lines = []
    for raw in conf.read_text(encoding="utf-8", errors="replace").splitlines():
        key = raw.split("=", 1)[0].strip() if "=" in raw and not raw.lstrip().startswith((";", "#")) else ""
        lines.append(f"{key} = {toggles[key]}" if key in toggles else raw)
    conf.write_text("\n".join(lines), encoding="utf-8")
    return private


# ---------------------------------------------------------------------
# Live LAN Broadcast / Responder Runner (Passive Default + Auth Active)
# ---------------------------------------------------------------------

async def run_lan_broadcast_audit(
    duration_sec: int = 30,
    mode: str = "passive",
    active_authorized: bool = False,
    interface: str = "",
    protocols: Optional[Dict[str, bool]] = None,
    options: Optional[Dict[str, bool]] = None,
    log_callback: Optional[Callable[[str, str], Any]] = None,
    should_stop: StopCheck = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Audit LLMNR/NBT-NS/mDNS broadcast exposure (passive zero-spoofing by default)."""
    def log(level: str, msg: str) -> None:
        if log_callback:
            try:
                log_callback(level, msg)
            except Exception:
                pass

    dur = max(10, min(int(duration_sec or 30), 3600))
    m = (mode or "passive").strip().lower()
    chosen = dict(DEFAULT_RESPONDER_PROTOCOLS)
    if isinstance(protocols, dict):
        for k in chosen:
            if k in protocols:
                chosen[k] = bool(protocols[k])

    if m == "active":
        if not active_authorized:
            raise ValueError("Responder Active Mode richiede autorizzazione esplicita del cliente.")
        iface = (interface or "").strip()
        if iface in ("", "all") or not _IFACE_RE.match(iface):
            raise ValueError("Active Mode richiede un'interfaccia di rete esplicita.")
        resp_home = _responder_home()
        if not resp_home:
            raise RuntimeError("Responder non disponibile per Active Mode (richiesto ambiente Linux/root).")
        _require_root_for_active()
        work = Path(tempfile.mkdtemp(prefix="uriel_responder_"))
        try:
            private = _build_responder_tree(resp_home, work, chosen, options or dict(DEFAULT_RESPONDER_OPTIONS))
            args = [sys.executable, str(private / "Responder.py"), "-I", iface]
            if (options or {}).get("wpad"):
                args.append("-w")
            if (options or {}).get("force_wpad_auth"):
                args.append("-F")
            log("WARN", f"[Responder] Active autorizzato su '{iface}' per {dur}s (stop automatico).")
            result = await run_process(args, timeout=float(dur), cwd=str(private), env=isolated_env(work / "env"), should_stop=should_stop)
            raw = _ANSI_RE.sub("", result.text)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        ips = sorted({ip for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", raw) if _own_ip(ip) is False})
        findings = []
        if ips:
            findings.append({
                "host": ips[0], "port": 5355, "protocol": "udp", "service": "llmnr/nbns",
                "title": f"[Responder Active] Host vulnerabili a Poisoning LLMNR/NBT-NS ({len(ips)} IP)",
                "severity": "high", "cvss": 8.0, "cve_ids": "", "cwe_id": "CWE-290", "source_engine": "responder",
                "description": "Durante il test attivo autorizzato Responder ha intercettato query di broadcast LLMNR/NBT-NS vulnerabili.",
                "evidence": f"Host osservati: {', '.join(ips[:15])}",
                "remediation": "Disabilitare LLMNR (GPO Turn off multicast name resolution) e NetBIOS over TCP/IP.",
                "mitre_tactic": "Credential Access", "mitre_technique": "T1557.001 - LLMNR/NBT-NS Poisoning",
            })
        return {"mode": "active", "duration": dur, "hosts_seen": ips}, findings

    # Passive Mode (zero packets transmitted; cross-platform UDP listener)
    specs = [(p, lbl, mc) for key, (p, lbl, mc) in (
        ("llmnr", (5355, "LLMNR", "224.0.0.252")), ("nbns", (137, "NBT-NS", "")), ("mdns", (5353, "mDNS", "224.0.0.251")),
    ) if chosen.get(key)]
    if not specs:
        raise ValueError("Abilita almeno un protocollo broadcast (LLMNR, NBT-NS o mDNS).")
    own_ips = _local_ipv4_set()
    log("INFO", f"[LAN Sniffer] Ascolto passivo UDP ({', '.join(f'{lbl}:{p}' for p, lbl, _ in specs)}) per {dur}s (zero spoofing)...")
    observed: Dict[str, Set[str]] = {}
    loop = asyncio.get_running_loop()

    class _PassiveProto(asyncio.DatagramProtocol):
        def __init__(self, proto_label: str) -> None:
            self.proto_label = proto_label

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            if addr[0] not in own_ips:  # our own announcements are not a finding
                observed.setdefault(addr[0], set()).add(self.proto_label)

    transports: List[asyncio.BaseTransport] = []
    for port, lbl, mcast in specs:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", port))
            if mcast:
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                    struct.pack("4s4s", socket.inet_aton(mcast), socket.inet_aton("0.0.0.0")))
                except OSError:
                    pass
            tr, _ = await loop.create_datagram_endpoint(lambda l=lbl: _PassiveProto(l), sock=sock)
            transports.append(tr)
        except OSError as exc:
            log("WARN", f"[LAN Sniffer] UDP/{port} ({lbl}) non disponibile: {exc}")

    try:
        waited = 0.0
        while waited < dur and not (should_stop and should_stop()):
            await asyncio.sleep(min(0.5, dur - waited))
            waited += 0.5
    finally:
        for tr in transports:
            try:
                tr.close()
            except Exception:
                pass

    findings = []
    for ip, protos in sorted(observed.items()):
        hot = bool(protos & {"LLMNR", "NBT-NS"})
        findings.append({
            "host": ip, "port": 5355 if "LLMNR" in protos else (137 if "NBT-NS" in protos else 5353),
            "protocol": "udp", "service": "/".join(sorted(protos)),
            "title": f"[Responder Passive] Traffico {', '.join(sorted(protos))} Rilevato su {ip}",
            "severity": "high" if hot else "medium", "cvss": 7.5 if hot else 5.0,
            "cve_ids": "", "cwe_id": "CWE-290", "source_engine": "responder",
            "description": f"L'host {ip} trasmette query broadcast {'/'.join(sorted(protos))} intercettabili in LAN (test passivo a zero pacchetti).",
            "evidence": f"Protocolli rilevati in ascolto passivo ({dur}s): {', '.join(sorted(protos))}",
            "remediation": "Disabilitare LLMNR via GPO ('Turn off multicast name resolution') e NetBIOS over TCP/IP sulle interfacce LAN.",
            "mitre_tactic": "Credential Access", "mitre_technique": "T1557.001 - LLMNR/NBT-NS Poisoning",
        })

    log("INFO", f"[LAN Sniffer] Ascolto passivo completato: {len(observed)} host esterni rilevati.")
    return {"mode": "passive", "duration": dur, "hosts_seen": sorted(observed.keys())}, findings


def _local_ipv4_set() -> Set[str]:
    ips = {"0.0.0.0", "127.0.0.1"}
    for item in list_network_interfaces():
        ips.add(item.get("ip", ""))
    return ips


def _own_ip(ip: str) -> bool:
    return ip in _local_ipv4_set()


# ---------------------------------------------------------------------
# Target & credential validation
# ---------------------------------------------------------------------

def validate_internal_target(value: str) -> str:
    """One NetExec target: an IP, CIDR, IPv4 range or hostname — never a flag or a local path.

    NetExec reads a target as a file when a file of that name exists, and treats a leading '-' as an option.
    """
    raw = (value or "").strip()
    if not raw or raw.startswith("-") or re.search(r"[\s\x00-\x1f\"'`;|&$<>\\]", raw):
        raise ValueError(f"Target interno non valido: {value!r}")
    if os.path.exists(raw):
        raise ValueError(f"Target interno non valido (percorso locale): {value!r}")
    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})$", raw)
    if m:
        try:
            ipaddress.IPv4Address(m.group(1))
            ipaddress.IPv4Address(m.group(2) if "." in m.group(2) else f"{m.group(1).rsplit('.', 1)[0]}.{m.group(2)}")
            return raw
        except ValueError as exc:
            raise ValueError(f"Range interno non valido: {value!r}") from exc
    try:
        ipaddress.ip_network(raw, strict=False)
        return raw
    except ValueError:
        pass
    if _DOMAIN_NAME_RE.match(raw):
        return raw
    raise ValueError(f"Target interno non valido: {value!r}")


def validate_internal_targets(text: str) -> List[str]:
    out: List[str] = []
    for token in re.split(r"[\s,;]+", text or ""):
        if token.strip():
            out.append(validate_internal_target(token))
    if not out:
        raise ValueError("Nessun target interno valido fornito.")
    return out[:MAX_PER_HOST_TARGETS]


def _validate_username(value: str) -> str:
    user = (value or "").strip()
    if not user:
        return ""
    if os.path.exists(user) or not _USERNAME_RE.match(user):
        raise ValueError("Username non valido (nessun percorso, flag o carattere speciale).")
    return user


def _validate_domain(value: str) -> str:
    dom = (value or "").strip()
    if not dom:
        return ""
    if not _DOMAIN_NAME_RE.match(dom):
        raise ValueError("Dominio non valido.")
    return dom


# ---------------------------------------------------------------------
# Background Orchestrator for Live Internal & AD Scans
# ---------------------------------------------------------------------

def start_internal_ad_scan_in_background(scan_id: int, payload: Dict[str, Any]) -> None:
    start_in_background(scan_id, lambda run: _run_internal_ad_pipeline(run, payload))


def _nxc_base_args(path: str, proto: str, target: str, username: str, domain: str, secret_file: Optional[Path]) -> List[str]:
    args = [path, proto, target, "--timeout", "30"]
    if username:
        args.extend(["-u", username, "-p", str(secret_file) if secret_file else ""])
        if domain:
            args.extend(["-d", domain])
    else:
        args.extend(["-u", "", "-p", ""])
    return args


async def execute_internal_ad_modules(
    scan_id: int,
    targets: str,
    payload: Dict[str, Any],
    append_log: Callable[[str, str], Any],
    update_progress: Callable[[int, str], Any],
    base_progress: int = 20,
    should_stop: StopCheck = None,
    statuses: Optional[Dict[str, "EngineStatus"]] = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Execute enabled Internal/AD modules (NetExec, Enum4linux-ng, BloodHound, AzureHound, optional Responder).

    Credentials never reach the command line (NetExec/enum4linux read them from a 0600 file, AzureHound from the
    environment) nor the logs, and each module is isolated so one failure does not sink the others.
    """
    stop = should_stop or (lambda: False)
    status_map = statuses if statuses is not None else {}

    def st(engine: str) -> "EngineStatus":
        return status_map.setdefault(engine, EngineStatus())

    target_list = validate_internal_targets(str(targets or payload.get("targets") or ""))
    domain = _validate_domain(payload.get("domain") or "")
    username = _validate_username(payload.get("username") or "")
    password = str(payload.get("password") or "")
    authed = bool(username and password)
    tools = detect_internal_tools()
    all_findings: List[Dict[str, Any]] = []
    internal_summary: Dict[str, Any] = {"targets": ", ".join(target_list), "domain": domain}
    work = Path(tempfile.mkdtemp(prefix="uriel_internal_"))
    secret_file: Optional[Path] = None
    if password:
        secret_file = work / "secret"
        write_private_file(secret_file, (password + "\n").encode("utf-8"))

    try:
        if payload.get("enable_netexec") and not stop():
            engine = st("netexec")
            if not tools["netexec"]["installed"]:
                engine.degrade("skipped", "NetExec non installato")
                append_log("WARN", "[NetExec] Binario non installato: installalo dal pannello Internal & AD.")
            else:
                update_progress(min(89, base_progress), "Esecuzione NetExec (audit protocolli interni)...")
                protos = [p for p in (payload.get("netexec_protocols") or ["smb"]) if p in NETEXEC_PROTOCOLS]
                checks = set(payload.get("netexec_checks") or [])
                env = isolated_env(work / "nxc_home")
                env["NXC_PATH"] = str(work / "nxc_home" / ".nxc")  # credential DB & workspaces land in the temp tree
                for proto in protos:
                    for target in target_list:
                        if stop():
                            break
                        args = _nxc_base_args(tools["netexec"]["path"], proto, target, username, domain, secret_file)
                        if proto == "smb":
                            if "null_shares" in checks or not authed:
                                args.append("--shares")
                            if "pass_pol" in checks:
                                args.append("--pass-pol")
                        if proto == "ldap":
                            if "pass_pol" in checks:
                                args.append("--pass-pol")
                            if authed and "kerberoast" in checks:
                                args.extend(["--kerberoasting", str(work / "nxc_krb.txt")])
                            if authed and "asrep" in checks:
                                args.extend(["--asreproast", str(work / "nxc_asrep.txt")])
                            if authed and "delegation" in checks:
                                args.append("--find-delegation")
                            if authed and "laps" in checks:
                                args.extend(["-M", "laps"])
                            if authed and "adcs" in checks:
                                args.extend(["-M", "adcs"])
                        try:
                            result = await run_process(args, timeout=300, env=env, cwd=str(work), should_stop=stop)
                        except OSError as exc:
                            engine.degrade("partial", f"NetExec non eseguibile: {type(exc).__name__}")
                            append_log("ERROR", f"[NetExec/{proto.upper()}] Avvio fallito.")
                            continue
                        if result.timed_out:
                            engine.degrade("partial", f"NetExec {proto} in timeout")
                        parsed = parse_netexec_output(result.text, target, proto, authenticated=authed)
                        all_findings.extend(parsed)
                        for ip, info in parse_netexec_hosts(result.text).items():
                            internal_summary.setdefault("hosts", {})[ip] = info
                        append_log("INFO", f"[NetExec/{proto.upper()}] {target}: generati {len(parsed)} finding.")
                engine.findings = sum(1 for f in all_findings if f["source_engine"] == "netexec")

        if payload.get("enable_enum4linux") and not stop():
            engine = st("enum4linux_ng")
            if not tools["enum4linux_ng"]["installed"] or platform.system() == "Windows":
                engine.degrade("skipped", "enum4linux-ng disponibile solo su Linux con strumenti samba")
                append_log("WARN", "[Enum4linux-ng] Esecuzione diretta disponibile su Linux con samba/rpcclient installati.")
            else:
                update_progress(min(89, base_progress + 2), "Esecuzione Enum4linux-ng...")
                out_prefix = work / "e4l"
                e4l_args = [str(_venv_python(ENUM4LINUX_VENV_DIR) or sys.executable), tools["enum4linux_ng"]["path"],
                            "-A", "-oJ", str(out_prefix), target_list[0]]
                if domain:
                    e4l_args.extend(["-w", domain])
                if authed:
                    e4l_args.extend(["-u", username, "-p", str(secret_file)])  # enum4linux-ng reads -p from a file path too
                try:
                    await run_process(e4l_args, timeout=300, env=isolated_env(work / "e4l_home"), cwd=str(work), should_stop=stop)
                except OSError:
                    engine.degrade("failed", "enum4linux-ng non eseguibile")
                jfile = Path(f"{out_prefix}.json")
                if jfile.is_file():
                    e_sum, e_find = parse_enum4linux_ng_json(jfile.read_text(encoding="utf-8", errors="replace"), target_list[0], authenticated=authed)
                    internal_summary["enum4linux"] = e_sum
                    all_findings.extend(e_find)
                    engine.findings = len(e_find)
                else:
                    engine.degrade("partial", "enum4linux-ng non ha prodotto output JSON")

        if payload.get("enable_bloodhound") and not stop():
            engine = st("bloodhound")
            if not tools["bloodhound"]["installed"]:
                engine.degrade("skipped", "bloodhound-python non installato")
                append_log("WARN", "[BloodHound] bloodhound-python non installato.")
            elif not (domain and authed):
                engine.degrade("skipped", "servono Domain, Username e Password")
                append_log("WARN", "[BloodHound] Richiesti Domain, Username e Password AD per raccolta live.")
            else:
                update_progress(min(89, base_progress + 4), "Raccolta grafo Active Directory (BloodHound)...")
                coll = work / "bh"
                coll.mkdir()
                bh_args = [tools["bloodhound"]["path"], "-d", domain, "-u", username, "-p", password, "-c", "Default", "--zip", "-ns", target_list[0]]
                try:
                    res = await run_process(bh_args, timeout=600, env=isolated_env(work / "bh_home"), cwd=str(coll), should_stop=stop)
                    if res.timed_out:
                        engine.degrade("partial", "BloodHound in timeout")
                except OSError:
                    engine.degrade("failed", "bloodhound-python non eseguibile")
                zips = sorted(coll.glob("*.zip"))
                if zips:
                    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
                    dest = EXPORTS_DIR / f"scan_{scan_id}_bloodhound.zip"
                    shutil.copy2(zips[0], dest)
                    try:
                        ad_sum, bh_find = analyze_bloodhound_archive(dest.read_bytes(), dest.name)
                        internal_summary["bloodhound"] = ad_sum
                        internal_summary["export_available"] = True
                        all_findings.extend(bh_find)
                        engine.findings = len(bh_find)
                    except ValueError as exc:
                        engine.degrade("partial", f"Export BloodHound non analizzabile: {exc}")
                else:
                    engine.degrade("partial", "BloodHound non ha prodotto un archivio (credenziali o DC non raggiungibile)")

        if payload.get("enable_azurehound") and not stop():
            engine = st("azurehound")
            az_t = str(payload.get("azure_tenant_id") or "").strip()
            az_c = str(payload.get("azure_client_id") or "").strip()
            az_s = str(payload.get("azure_client_secret") or "").strip()
            if not tools["azurehound"]["installed"]:
                engine.degrade("skipped", "azurehound non installato")
                append_log("WARN", "[AzureHound] Binario azurehound non installato.")
            elif not (az_t and az_c and az_s):
                engine.degrade("skipped", "servono Tenant ID, Client ID e Client Secret")
                append_log("WARN", "[AzureHound] Richiesti Tenant ID, Client ID e Client Secret per raccolta live.")
            elif not (_AZURE_ID_RE.match(az_t) and _AZURE_ID_RE.match(az_c)):
                engine.degrade("failed", "Tenant ID o Client ID non validi")
            else:
                update_progress(min(89, base_progress + 6), "Raccolta identità Entra ID (AzureHound)...")
                out_json = work / "azurehound.json"
                env = isolated_env(work / "ah_home")
                # Secret via environment (viper AutomaticEnv with prefix AZUREHOUND): never on the command line
                env.update({"AZUREHOUND_TENANT": az_t, "AZUREHOUND_APP": az_c, "AZUREHOUND_SECRET": az_s})
                try:
                    res = await run_process(
                        [tools["azurehound"]["path"], "list", "-o", str(out_json)],
                        timeout=600, env=env, cwd=str(work), should_stop=stop,
                    )
                    if res.timed_out:
                        engine.degrade("partial", "AzureHound in timeout")
                except OSError:
                    engine.degrade("failed", "azurehound non eseguibile")
                if out_json.is_file() and out_json.stat().st_size > 0:
                    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
                    dest = EXPORTS_DIR / f"scan_{scan_id}_azurehound.zip"
                    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                        zf.write(out_json, arcname="azurehound.json")
                    try:
                        entra_sum, ah_find = analyze_azurehound_json(out_json.read_bytes(), "azurehound.json")
                        internal_summary["azurehound"] = entra_sum
                        internal_summary["export_available"] = True
                        all_findings.extend(ah_find)
                        engine.findings = len(ah_find)
                    except ValueError as exc:
                        engine.degrade("partial", f"Output AzureHound non analizzabile: {exc}")
                else:
                    engine.degrade("partial", "AzureHound non ha prodotto output (credenziali o permessi)")

        if payload.get("enable_responder") and not stop():
            engine = st("responder")
            update_progress(min(89, base_progress + 7), "Audit broadcast LAN (LLMNR / NBT-NS / mDNS)...")
            try:
                lan_sum, lan_find = await run_lan_broadcast_audit(
                    duration_sec=int(payload.get("responder_duration_sec") or 30),
                    mode=str(payload.get("responder_mode") or "passive"),
                    active_authorized=bool(payload.get("responder_active_authorized")),
                    interface=str(payload.get("responder_interface") or ""),
                    protocols=payload.get("responder_protocols"),
                    options=payload.get("responder_options"),
                    log_callback=append_log,
                    should_stop=stop,
                )
                internal_summary["lan_broadcast"] = lan_sum
                all_findings.extend(lan_find)
                engine.findings = len(lan_find)
            except (ValueError, RuntimeError) as exc:
                engine.degrade("failed", str(exc)[:200])
                append_log("WARN", f"[Responder] {exc}")

        internal_summary["hosts_detail"] = internal_summary.pop("hosts", {})
        internal_summary["engine_status"] = {k: v.as_dict() for k, v in status_map.items()}
        return internal_summary, all_findings
    finally:
        shutil.rmtree(work, ignore_errors=True)


async def _run_internal_ad_pipeline(run: "ScanRun", payload: Dict[str, Any]) -> None:
    statuses: Dict[str, EngineStatus] = {}
    try:
        summary, findings = await execute_internal_ad_modules(
            scan_id=run.scan_id,
            targets=str(payload.get("targets") or ""),
            payload=payload,
            append_log=run.log,
            update_progress=run.progress,
            base_progress=20,
            should_stop=run.stopped,
            statuses=statuses,
        )
    except ValueError as exc:
        run.check_stop()
        statuses.setdefault("internal_ad", EngineStatus()).degrade("failed", str(exc)[:300])
        await run.finish([], [], {"engines_used": ["internal_ad"]}, statuses, "")
        return

    run.progress(90, "Consolidamento risultati Internal & AD Security...")
    run.save_findings(findings, "netexec")
    run.check_stop()
    hosts_map = summary.pop("hosts_detail", {})
    hosts = list(hosts_map.values()) if hosts_map else [{
        "ip": summary.get("targets") or "internal", "hostname": summary.get("domain") or "Internal LAN",
        "os": "Active Directory / LAN", "ports": [],
    }]
    engines = {k: v for k, v in statuses.items()} or {"internal_ad": EngineStatus(status="failed", reason="nessun modulo eseguito")}
    counts = {"total_hosts": len(hosts), "up_hosts": len(hosts_map), "total_ports": sum(len(h["ports"]) for h in hosts)}
    await run.finish(findings, hosts, {"engines_used": ["internal_ad"], "internal_ad": summary, **counts}, engines, "Audit Internal & AD completato")
