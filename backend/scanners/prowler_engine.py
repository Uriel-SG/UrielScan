import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from backend.crypto import decrypt_json, encrypt_json, write_private_file
from backend.scanners.common import EngineStatus, StopCheck, run_process
from backend.scanners.scan_run import ScanRun, isolated_env, start_in_background

BASE_DIR = Path(__file__).resolve().parent.parent.parent
BIN_DIR = BASE_DIR / "bin"
PROWLER_VENV_DIR = BIN_DIR / "prowler_venv"
# Pinned: a release nobody reviewed must not land on the server by itself. Override to upgrade.
PROWLER_VERSION = os.environ.get("URIELSCAN_PROWLER_VERSION", "5.55.0").strip()

# Ids are the framework files shipped with Prowler: they differ per provider, a generic id makes it exit at once
COMPLIANCE_FRAMEWORKS: List[Dict[str, str]] = [
    {"id": "", "label": "All Default Checks (Full Audit)"},
    {"id": "cis_3.0_aws", "label": "CIS AWS Foundations Benchmark v3.0"},
    {"id": "cis_2.1_azure", "label": "CIS Microsoft Azure Foundations v2.1"},
    {"id": "cis_2.0_gcp", "label": "CIS Google Cloud Platform v2.0"},
    {"id": "iso27001_2022_aws", "label": "ISO/IEC 27001:2022 (AWS)"},
    {"id": "iso27001_2022_azure", "label": "ISO/IEC 27001:2022 (Azure)"},
    {"id": "iso27001_2022_gcp", "label": "ISO/IEC 27001:2022 (GCP)"},
    {"id": "iso27001_2022_m365", "label": "ISO/IEC 27001:2022 (M365)"},
    {"id": "iso27001_2022_kubernetes", "label": "ISO/IEC 27001:2022 (Kubernetes)"},
    {"id": "nis2_aws", "label": "NIS2 Directive Controls (AWS)"},
    {"id": "nis2_azure", "label": "NIS2 Directive Controls (Azure)"},
    {"id": "nis2_gcp", "label": "NIS2 Directive Controls (GCP)"},
    {"id": "gdpr_aws", "label": "GDPR Data Protection (AWS)"},
    {"id": "gdpr_azure", "label": "GDPR Data Protection (Azure)"},
    {"id": "soc2_aws", "label": "SOC 2 Type II (AWS)"},
    {"id": "soc2_azure", "label": "SOC 2 Type II (Azure)"},
    {"id": "soc2_gcp", "label": "SOC 2 Type II (GCP)"},
    {"id": "soc2_m365", "label": "SOC 2 Type II (M365)"},
    {"id": "pci_4.0_aws", "label": "PCI-DSS v4.0 (AWS)"},
    {"id": "pci_4.0_azure", "label": "PCI-DSS v4.0 (Azure)"},
    {"id": "pci_4.0_gcp", "label": "PCI-DSS v4.0 (GCP)"},
    {"id": "pci_4.0_kubernetes", "label": "PCI-DSS v4.0 (Kubernetes)"},
    {"id": "nist_800_53_revision_5_aws", "label": "NIST SP 800-53 Rev. 5 (AWS)"},
]

CLOUD_PROVIDERS: Dict[str, Dict[str, Any]] = {
    "aws": {
        "id": "aws",
        "label": "Amazon Web Services (AWS)",
        "short": "AWS",
        "default_region": "eu-west-1",
        "default_services": ["iam", "s3", "ec2", "vpc", "rds", "cloudtrail", "kms"],
        "compliances": ["", "cis_3.0_aws", "iso27001_2022_aws", "nis2_aws", "gdpr_aws", "soc2_aws", "pci_4.0_aws", "nist_800_53_revision_5_aws"],
        "fields": [
            {"key": "aws_access_key_id", "label": "AWS Access Key ID", "secret": False, "placeholder": "AKIA..."},
            {"key": "aws_secret_access_key", "label": "AWS Secret Access Key", "secret": True, "placeholder": "********"},
            {"key": "aws_session_token", "label": "Session Token (optional STS)", "secret": True, "placeholder": "FwoG..."},
            {"key": "aws_role_arn", "label": "Assume Role ARN (optional)", "secret": False, "placeholder": "arn:aws:iam::123456789012:role/ProwlerAudit"},
        ],
    },
    "azure": {
        "id": "azure",
        "label": "Microsoft Azure",
        "short": "Azure",
        "default_region": "",
        "default_services": ["iam", "entra", "storage", "network", "keyvault", "defender"],
        "compliances": ["", "cis_2.1_azure", "iso27001_2022_azure", "nis2_azure", "gdpr_azure", "soc2_azure", "pci_4.0_azure"],
        "fields": [
            {"key": "azure_tenant_id", "label": "Tenant ID", "secret": False, "placeholder": "00000000-0000-0000-0000-000000000000"},
            {"key": "azure_client_id", "label": "Client ID (App Registration)", "secret": False, "placeholder": "00000000-0000-0000-0000-000000000000"},
            {"key": "azure_client_secret", "label": "Client Secret", "secret": True, "placeholder": "********"},
            {"key": "azure_subscription_id", "label": "Subscription ID (optional)", "secret": False, "placeholder": "sub-uuid"},
        ],
    },
    "gcp": {
        "id": "gcp",
        "label": "Google Cloud Platform (GCP)",
        "short": "GCP",
        "default_region": "",
        "default_services": ["iam", "compute", "storage", "cloudsql", "kms", "logging"],
        "compliances": ["", "cis_2.0_gcp", "iso27001_2022_gcp", "nis2_gcp", "soc2_gcp", "pci_4.0_gcp"],
        "fields": [
            {"key": "gcp_project_id", "label": "Project ID (optional)", "secret": False, "placeholder": "my-gcp-project"},
            {"key": "gcp_service_account_json", "label": "Service Account JSON", "secret": True, "placeholder": "{\"type\": \"service_account\", ...}", "multiline": True},
        ],
    },
    "m365": {
        "id": "m365",
        "label": "Microsoft 365 (M365)",
        "short": "M365",
        "default_region": "",
        "default_services": ["entra", "defender", "exchange", "sharepoint", "teams"],
        "compliances": ["", "iso27001_2022_m365", "soc2_m365"],
        "fields": [
            {"key": "azure_tenant_id", "label": "Tenant ID", "secret": False, "placeholder": "tenant-uuid"},
            {"key": "azure_client_id", "label": "Client ID", "secret": False, "placeholder": "app-uuid"},
            {"key": "azure_client_secret", "label": "Client Secret", "secret": True, "placeholder": "********"},
        ],
    },
    "kubernetes": {
        "id": "kubernetes",
        "label": "Kubernetes Cluster",
        "short": "Kubernetes",
        "default_region": "",
        "default_services": ["apiserver", "etcd", "rbac", "core", "kubelet"],
        "compliances": ["", "iso27001_2022_kubernetes", "pci_4.0_kubernetes"],
        "fields": [
            {"key": "kubeconfig_yaml", "label": "Kubeconfig YAML Content", "secret": True, "placeholder": "apiVersion: v1\nclusters: ...", "multiline": True},
            {"key": "kube_context", "label": "Context Name (optional)", "secret": False, "placeholder": "prod-cluster"},
        ],
    },
    "github": {
        "id": "github",
        "label": "GitHub Organizations & Repos",
        "short": "GitHub",
        "default_region": "",
        "default_services": ["organization", "repository"],
        "compliances": [""],
        "fields": [
            {"key": "github_token", "label": "Personal Access Token (PAT)", "secret": True, "placeholder": "ghp_... / github_pat_..."},
            {"key": "github_org", "label": "Organization / Owner (optional)", "secret": False, "placeholder": "acme-corp"},
        ],
    },
}

_SEV_CVSS = {
    "critical": 9.5,
    "high": 7.8,
    "medium": 5.3,
    "low": 3.1,
    "info": 0.0,
}

_SAFE_TOKEN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/@+=,-]*$")

# Providers with few services: an unknown one makes Prowler exit before checking anything
_KNOWN_SERVICES: Dict[str, set] = {
    "kubernetes": {"apiserver", "controllermanager", "core", "etcd", "kubelet", "rbac", "scheduler"},
    "m365": {"admincenter", "defender", "defenderidentity", "defenderxdr", "entra", "exchange", "intune", "purview",
             "sharepoint", "teams"},
    "github": {"githubactions", "organization", "repository"},
}

_REQUIRED_CREDENTIALS: Dict[str, Tuple[str, ...]] = {
    "aws": ("aws_access_key_id", "aws_secret_access_key"),
    "azure": ("azure_tenant_id", "azure_client_id", "azure_client_secret"),
    "m365": ("azure_tenant_id", "azure_client_id", "azure_client_secret"),
    "gcp": ("gcp_service_account_json",),
    "kubernetes": ("kubeconfig_yaml",),
    "github": ("github_token",),
}


# ---------------------------------------------------------------------
# Cloud Profile Secrets
# ---------------------------------------------------------------------

def encrypt_cloud_credentials(creds: Dict[str, Any]) -> str:
    return encrypt_json(creds or {})


def decrypt_cloud_credentials(token: str) -> Dict[str, Any]:
    """Empty dict when the token cannot be opened; validate_cloud_credentials then refuses the scan."""
    return decrypt_json(token)


def mask_cloud_credentials(creds: Dict[str, Any]) -> Dict[str, str]:
    """Return masked previews for API responses; never expose raw secrets, not even in part."""
    masked: Dict[str, str] = {}
    for k, v in (creds or {}).items():
        val = str(v or "").strip()
        if not val:
            continue
        low_k = k.lower()
        if low_k == "aws_access_key_id":  # an identifier, not a secret: the tail tells two profiles apart
            masked[k] = f"****{val[-4:]}" if len(val) > 8 else "********"
        elif any(s in low_k for s in ("secret", "token", "password", "json", "yaml", "key")):
            masked[k] = "***configured***"
        else:
            masked[k] = val
    return masked


def _vet_service_account(text: str) -> str:
    """Accept only a plain service account key.

    Other Google credential types ("external_account") can name files, URLs or programs to run on this server.
    """
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError("Service Account JSON non valido.") from exc
    if not isinstance(data, dict) or data.get("type") != "service_account":
        raise ValueError("Service Account JSON non valido: serve una chiave di tipo 'service_account'.")
    if not data.get("private_key") or not data.get("client_email"):
        raise ValueError("Service Account JSON incompleto: mancano private_key o client_email.")
    keep = ("type", "project_id", "private_key_id", "private_key", "client_email", "client_id")
    clean = {k: str(data[k]) for k in keep if data.get(k)}
    clean["token_uri"] = "https://oauth2.googleapis.com/token"
    return json.dumps(clean)


_KUBE_USER_KEYS = {"token", "client-certificate-data", "client-key-data", "username", "password"}
_KUBE_CLUSTER_KEYS = {"server", "certificate-authority-data", "insecure-skip-tls-verify", "tls-server-name"}
_KUBE_IGNORED_KEYS = {"extensions"}


def vet_kubeconfig(text: str) -> str:
    """Return a kubeconfig rebuilt from the few fields that carry data only.

    ``exec`` and ``auth-provider`` run programs on this server; ``tokenFile``, ``client-key`` and the other path
    fields read its files. Anything not known to be harmless is refused, not dropped silently.
    """
    if len(text) > 512 * 1024:
        raise ValueError("Kubeconfig troppo grande (max 512 KB).")
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError("PyYAML non installato: esegui 'pip install -r requirements.txt'.") from exc
    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError, ValueError) as exc:
        raise ValueError("Kubeconfig YAML non valido.") from exc
    if not isinstance(data, dict):
        raise ValueError("Kubeconfig YAML non valido.")

    def section(name: str, inner: str, allowed: set) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        rows = data.get(name) or []
        if not isinstance(rows, list):
            raise ValueError(f"Kubeconfig non valido: '{name}' deve essere una lista.")
        for row in rows:
            body = row.get(inner) if isinstance(row, dict) else None
            if not isinstance(body, dict):
                raise ValueError(f"Kubeconfig non valido: voce '{name}' incompleta.")
            refused = sorted(str(k) for k in body if k not in allowed and k not in _KUBE_IGNORED_KEYS)
            if refused:
                raise ValueError(
                    f"Kubeconfig rifiutato: campi non consentiti in '{name}': {', '.join(refused)[:200]}. "
                    "Usa un token o certificati incorporati (*-data): plugin exec e percorsi di file non sono ammessi."
                )
            values = {k: v for k, v in body.items() if k in allowed}
            if any(not isinstance(v, (str, bool, int, float)) for v in values.values()):
                raise ValueError(f"Kubeconfig non valido: valori non semplici in '{name}'.")
            out.append({"name": str(row.get("name") or ""), inner: values})
        return out

    clean = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": section("clusters", "cluster", _KUBE_CLUSTER_KEYS),
        "users": section("users", "user", _KUBE_USER_KEYS),
        "contexts": section("contexts", "context", {"cluster", "user", "namespace"}),
        "current-context": str(data.get("current-context") or ""),
    }
    if not clean["clusters"] or not clean["contexts"]:
        raise ValueError("Kubeconfig incompleto: servono almeno un cluster e un context.")
    if any(not re.match(r"^https?://", str(c["cluster"].get("server") or "")) for c in clean["clusters"]):
        raise ValueError("Kubeconfig non valido: 'server' deve essere un URL http(s).")
    return yaml.safe_dump(clean, sort_keys=False)


def validate_cloud_credentials(provider: str, credentials: Optional[Dict[str, Any]]) -> None:
    """Raise ValueError unless the customer's own credentials are complete.

    Without them Prowler would silently fall back to whatever this server can reach (its instance role, the
    ~/.aws of the service user) and audit the wrong account.
    """
    prov = (provider or "").strip().lower()
    if prov not in CLOUD_PROVIDERS:
        raise ValueError(f"Unsupported cloud provider: {provider}")
    creds = credentials or {}
    labels = {f["key"]: f["label"] for f in CLOUD_PROVIDERS[prov]["fields"]}
    missing = [labels.get(k, k) for k in _REQUIRED_CREDENTIALS[prov] if not str(creds.get(k) or "").strip()]
    if missing:
        raise ValueError(
            f"Credenziali {CLOUD_PROVIDERS[prov]['short']} mancanti o non decifrabili: {', '.join(missing)}. "
            "Reinserisci le credenziali nel profilo."
        )
    if prov == "gcp":
        _vet_service_account(str(creds["gcp_service_account_json"]))
    if prov == "kubernetes":
        vet_kubeconfig(str(creds["kubeconfig_yaml"]))


def resolve_compliance(provider: str, compliance: str) -> str:
    """Map a framework id (also the generic ones of earlier releases) to the id of this provider."""
    comp = (compliance or "").strip()
    if not comp:
        return ""
    allowed = CLOUD_PROVIDERS[provider]["compliances"]
    aliases = {"nist_800_53": "nist_800_53_revision_5"}
    for candidate in (comp, f"{aliases.get(comp, comp)}_{provider}"):
        if candidate in allowed:
            return candidate
    raise ValueError(f"Il framework '{comp[:60]}' non è disponibile in Prowler per {CLOUD_PROVIDERS[provider]['short']}.")


def _redact(text: str, creds: Dict[str, Any]) -> str:
    """Prowler echoes parts of its configuration in errors: no credential may reach logs or the UI."""
    values = set()
    for key, raw in (creds or {}).items():
        if key in ("azure_subscription_id", "gcp_project_id", "kube_context", "github_org", "aws_role_arn"):
            continue
        val = str(raw or "").strip()
        values.add(val)
        values.update(re.findall(r"[A-Za-z0-9+/=_.~-]{16,}", val))
    for val in sorted((v for v in values if len(v) >= 6), key=len, reverse=True):
        text = text.replace(val, "***")
    return text


# ---------------------------------------------------------------------
# Detection & Isolated Venv Auto-Installer
# ---------------------------------------------------------------------

def _prowler_venv_bin() -> Optional[Path]:
    candidates = [
        PROWLER_VENV_DIR / "Scripts" / "prowler.exe",
        PROWLER_VENV_DIR / "Scripts" / "prowler",
        PROWLER_VENV_DIR / "bin" / "prowler",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


_VERSION_CACHE: Dict[Tuple[str, float], str] = {}


def _prowler_version(bin_path: str) -> str:
    """Prowler takes seconds to start and the status page polls: ask once per installed binary."""
    try:
        key = (bin_path, os.path.getmtime(bin_path))
    except OSError:
        return "Prowler CLI"
    if key not in _VERSION_CACHE:
        try:
            proc = subprocess.run([bin_path, "--version"], capture_output=True, text=True, timeout=20)
            out = (proc.stdout or proc.stderr or "").strip()
        except (OSError, subprocess.SubprocessError):
            return "Prowler CLI"
        _VERSION_CACHE[key] = out.splitlines()[0][:60] if out else "Prowler CLI"
    return _VERSION_CACHE[key]


def detect_prowler() -> Dict[str, Any]:
    vbin = _prowler_venv_bin()
    sys_bin = shutil.which("prowler")

    mode = "missing"
    bin_path = ""
    if vbin:
        mode, bin_path = "venv", str(vbin)
    elif sys_bin:
        mode, bin_path = "system", str(sys_bin)

    installed = mode in ("venv", "system")
    return {
        "installed": installed,
        "mode": mode,
        "path": bin_path,
        "version": _prowler_version(bin_path) if installed else "Not installed",
    }


async def install_prowler() -> Dict[str, Any]:
    """Install a pinned Prowler into isolated bin/prowler_venv without touching core dependencies."""
    det = detect_prowler()
    if det["installed"]:
        return {"success": True, "already_installed": True, **det, "message": f"Prowler già disponibile ({det['path']})."}
    if not (3, 10) <= sys.version_info[:2] < (3, 14):
        return {"success": False, "installed": False,
                "message": f"Prowler {PROWLER_VERSION} richiede Python 3.10-3.13 (in uso: {sys.version.split()[0]})."}
    if not re.fullmatch(r"\d+\.\d+\.\d+", PROWLER_VERSION):
        return {"success": False, "installed": False, "message": "URIELSCAN_PROWLER_VERSION non valida."}

    BIN_DIR.mkdir(parents=True, exist_ok=True)
    py_venv = PROWLER_VENV_DIR / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")

    try:
        if not py_venv.is_file():
            made = await run_process([sys.executable, "-m", "venv", str(PROWLER_VENV_DIR)], timeout=180)
            if not made.ok or not py_venv.is_file():
                return {"success": False, "installed": False, "message": f"Errore creazione venv Prowler: {made.error_tail(300)}"}

        done = await run_process(
            [str(py_venv), "-m", "pip", "install", "--disable-pip-version-check", "--no-input", f"prowler=={PROWLER_VERSION}"],
            timeout=1200,
        )
        if done.timed_out:
            return {"success": False, "installed": False, "message": "Timeout durante l'installazione di Prowler."}
        if not done.ok:
            return {"success": False, "installed": False,
                    "message": f"Installazione Prowler fallita: {done.error_tail(350) or done.text.strip()[-350:]}"}

        det_after = detect_prowler()
        return {
            "success": det_after["installed"],
            "message": f"Prowler {PROWLER_VERSION} installato in ambiente isolato." if det_after["installed"]
            else "Binario Prowler non trovato dopo installazione.",
            **det_after,
        }
    except Exception as exc:
        return {"success": False, "installed": False, "message": f"Errore installazione Prowler: {exc}"}


# ---------------------------------------------------------------------
# OCSF JSON Parser
# ---------------------------------------------------------------------

def _norm_sev(raw: Any) -> str:
    s = str(raw or "info").strip().lower()
    if s in ("critical", "high", "medium", "low"):
        return s
    return "info"


def _read_ocsf_records(raw_text: str) -> Tuple[List[Dict[str, Any]], bool]:
    """Records of a JSON array, of concatenated objects or of JSONL. Second value: False when the text is cut off.

    An interrupted Prowler leaves an array without its end: the complete objects before the cut are still good.
    """
    txt = (raw_text or "").strip().lstrip("\ufeff")
    if not txt:
        return [], True
    try:
        parsed = json.loads(txt)
        rows = parsed if isinstance(parsed, list) else [parsed]
        return [r for r in rows if isinstance(r, dict)], True
    except ValueError:
        pass
    decoder = json.JSONDecoder()
    records: List[Dict[str, Any]] = []
    in_array = txt.startswith("[")
    pos = 1 if in_array else 0
    closed = not in_array
    while pos < len(txt):
        if txt[pos] in " \t\r\n,":
            pos += 1
            continue
        if in_array and txt[pos] == "]":
            closed = True
            pos += 1
            continue
        try:
            obj, pos = decoder.raw_decode(txt, pos)
        except ValueError:
            return records, False
        if isinstance(obj, dict):
            records.append(obj)
        elif isinstance(obj, list):
            records.extend(r for r in obj if isinstance(r, dict))
    return records, closed


def parse_prowler_ocsf_json(
    raw_text: str,
    provider: str,
    compliance: str = "",
    services: Optional[List[str]] = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Parse Prowler OCSF JSON (array or JSONL) into posture metrics and UrielScan findings.

    ``pass_rate`` is None when nothing was evaluated: no result is not a perfect result.
    """
    records, complete = _read_ocsf_records(raw_text)

    passed = 0
    failed = 0
    manual = 0
    accounts: List[str] = []
    by_service: Dict[str, Dict[str, int]] = {}
    by_severity: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    findings: List[Dict[str, Any]] = []

    prov_upper = (provider or "cloud").upper()

    for rec in records:
        status = str(rec.get("status_code") or rec.get("status") or "").strip().upper()
        sev = _norm_sev(rec.get("severity"))
        finfo = rec.get("finding_info") or {}
        if not isinstance(finfo, dict):
            finfo = {}
        resources = rec.get("resources") or []
        res0 = resources[0] if isinstance(resources, list) and resources and isinstance(resources[0], dict) else {}
        grp = res0.get("group") or {}
        service_name = str(
            (grp.get("name") if isinstance(grp, dict) else "")
            or rec.get("service_name")
            or "cloud"
        ).strip().lower()
        res_uid = str(res0.get("uid") or res0.get("name") or "").strip()
        res_region = str(res0.get("region") or "").strip()

        cloud_obj = rec.get("cloud") or {}
        acct_obj = cloud_obj.get("account") if isinstance(cloud_obj, dict) else {}
        acct = str((acct_obj.get("uid") if isinstance(acct_obj, dict) else "") or "").strip()
        if acct and acct not in accounts:
            accounts.append(acct)

        svc_stats = by_service.setdefault(service_name, {"passed": 0, "failed": 0, "manual": 0})
        if status == "PASS":
            passed += 1
            svc_stats["passed"] += 1
            continue
        elif status == "MANUAL":
            manual += 1
            svc_stats["manual"] += 1
            continue
        elif status != "FAIL":
            continue

        failed += 1
        svc_stats["failed"] += 1
        by_severity[sev] = by_severity.get(sev, 0) + 1

        check_title = str(finfo.get("title") or rec.get("message") or "Cloud Security Misconfiguration").strip()
        check_desc = str(finfo.get("desc") or rec.get("status_detail") or check_title).strip()
        check_uid = str(finfo.get("uid") or "").strip()

        rem_obj = rec.get("remediation") or {}
        rem_desc = str((rem_obj.get("desc") if isinstance(rem_obj, dict) else "") or "").strip()
        rem_refs = rem_obj.get("references") if isinstance(rem_obj, dict) else []
        if isinstance(rem_refs, list) and rem_refs:
            rem_desc = f"{rem_desc}\nReferences: {', '.join(str(x) for x in rem_refs[:3])}".strip()

        ev_parts = [f"Provider: {prov_upper}", f"Service: {service_name}"]
        if acct:
            ev_parts.append(f"Account: {acct}")
        if res_region:
            ev_parts.append(f"Region: {res_region}")
        if res_uid:
            ev_parts.append(f"Resource: {res_uid}")
        if rec.get("status_detail"):
            ev_parts.append(f"Detail: {rec['status_detail']}")
        if check_uid:
            ev_parts.append(f"Check UID: {check_uid}")

        findings.append({
            "host": acct or res_uid or f"{provider}-cloud",
            "port": 0,
            "protocol": "api",
            "service": service_name,
            "title": f"[Prowler/{prov_upper}] {check_title}",
            "severity": sev,
            "cvss": _SEV_CVSS.get(sev, 5.0),
            "cve_ids": "",
            "cwe_id": "",
            "source_engine": "prowler",
            "description": check_desc[:1000],
            "evidence": "\n".join(ev_parts),
            "remediation": rem_desc or f"Apply security hardening best practices on {prov_upper} {service_name}.",
            "mitre_tactic": "Cloud Posture",
            "mitre_technique": f"CSPM / {compliance or 'Prowler Default'}",
        })

    total_checks = passed + failed + manual
    denom = passed + failed
    pass_rate = round((passed / denom) * 100.0, 1) if denom > 0 else None

    cloud_posture_summary: Dict[str, Any] = {
        "provider": provider,
        "account": accounts[0] if accounts else "-",
        "accounts": accounts[:100],
        "compliance": compliance or "Default Checks",
        "services": services or sorted(by_service.keys()),
        "passed": passed,
        "failed": failed,
        "manual": manual,
        "total_checks": total_checks,
        "pass_rate": pass_rate,
        "truncated": not complete,
        "by_service": by_service,
        "by_severity": by_severity,
    }
    return cloud_posture_summary, findings


# ---------------------------------------------------------------------
# Async Execution & Background Scan Runner
# ---------------------------------------------------------------------

def _timeout_seconds() -> float:
    try:
        minutes = float(os.environ.get("URIELSCAN_PROWLER_TIMEOUT_MIN", "120"))
    except ValueError:
        minutes = 120.0
    return max(5.0, min(minutes, 1440.0)) * 60.0


def _build_env(provider: str, creds: Dict[str, Any], region: str, work: Path) -> Dict[str, str]:
    """Environment built from scratch: no secret of this server, no ambient cloud identity."""
    env = isolated_env(work)
    env["AWS_EC2_METADATA_DISABLED"] = "true"

    def put(env_key: str, cred_key: str) -> None:
        val = str(creds.get(cred_key) or "").strip()
        if val:
            env[env_key] = val

    if provider == "aws":
        put("AWS_ACCESS_KEY_ID", "aws_access_key_id")
        put("AWS_SECRET_ACCESS_KEY", "aws_secret_access_key")
        put("AWS_SESSION_TOKEN", "aws_session_token")
        if region:
            env["AWS_DEFAULT_REGION"] = region
    elif provider in ("azure", "m365"):
        put("AZURE_TENANT_ID", "azure_tenant_id")
        put("AZURE_CLIENT_ID", "azure_client_id")
        put("AZURE_CLIENT_SECRET", "azure_client_secret")
        if provider == "m365":
            # The Exchange/Teams PowerShell modules live in the real home, not in the throwaway one
            modules = [str(Path.home() / ".local" / "share" / "powershell" / "Modules"), os.environ.get("PSModulePath", "")]
            env["PSModulePath"] = os.pathsep.join(m for m in modules if m)
    elif provider == "gcp":
        key_file = work / "gcp_sa.json"
        write_private_file(key_file, _vet_service_account(str(creds["gcp_service_account_json"])).encode("utf-8"))
        env["GOOGLE_APPLICATION_CREDENTIALS"] = str(key_file)
    elif provider == "github":
        put("GITHUB_PERSONAL_ACCESS_TOKEN", "github_token")
    return env


def _checked(label: str, value: Any) -> str:
    """An option typed by the user goes to the command line only if it cannot be read as another option."""
    val = str(value or "").strip()
    if val and not _SAFE_TOKEN_RE.match(val):
        raise ValueError(f"{label} non valido.")
    return val


async def run_prowler_scan(
    provider: str,
    credentials: Dict[str, Any],
    region: str = "",
    compliance: str = "",
    services: Optional[List[str]] = None,
    severities: Optional[List[str]] = None,
    log_callback: Optional[Callable[[str, str], Any]] = None,
    status: Optional[EngineStatus] = None,
    should_stop: StopCheck = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Execute Prowler CLI asynchronously using ephemeral credentials and parse OCSF output."""
    st = status if status is not None else EngineStatus()

    def log(level: str, msg: str) -> None:
        if log_callback:
            try:
                log_callback(level, msg)
            except Exception:
                pass

    prov = (provider or "aws").strip().lower()
    creds = credentials or {}
    validate_cloud_credentials(prov, creds)
    comp = resolve_compliance(prov, compliance)
    region = _checked("Region", region)

    det = await asyncio.to_thread(detect_prowler)
    if not det["installed"]:
        raise RuntimeError(
            "Prowler CLI non installato. Usa 'Installa Prowler' nella vista Cloud Security prima di avviare l'audit."
        )

    work = Path(tempfile.mkdtemp(prefix="uriel_prowler_"))  # 0700 on POSIX
    try:
        out_dir = work / "out"
        out_dir.mkdir()
        env = _build_env(prov, creds, region, work)

        args = [
            det["path"],
            prov,
            "--output-formats", "json-ocsf",
            "--output-directory", str(out_dir),
            "--no-banner",
        ]
        if prov == "aws":
            if region:
                args.extend(["--region", region])
            role = _checked("Assume Role ARN", creds.get("aws_role_arn"))
            if role:
                args.extend(["--role", role])
        elif prov in ("azure", "m365"):
            args.append("--sp-env-auth")
            sub = _checked("Subscription ID", creds.get("azure_subscription_id")) if prov == "azure" else ""
            if sub:
                args.extend(["--subscription-ids", sub])
        elif prov == "gcp":
            project = _checked("Project ID", creds.get("gcp_project_id"))
            if project:
                args.extend(["--project-ids", project])
        elif prov == "kubernetes":
            # Prowler ignores KUBECONFIG: without this option it reads ~/.kube/config of the service user
            kube_file = work / "kubeconfig.yaml"
            write_private_file(kube_file, vet_kubeconfig(str(creds["kubeconfig_yaml"])).encode("utf-8"))
            args.extend(["--kubeconfig-file", str(kube_file)])
            context = _checked("Context", creds.get("kube_context"))
            if context:
                args.extend(["--context", context])
        elif prov == "github":
            owner = _checked("Organization", creds.get("github_org"))
            if owner:
                args.extend(["--organizations", owner])

        clean_sevs = [s.strip().lower() for s in (severities or []) if s.strip().lower() in {"critical", "high", "medium", "low", "informational", "info"}]
        if clean_sevs:
            args.extend(["--severity", *[("informational" if s == "info" else s) for s in clean_sevs]])

        clean_svcs = [_checked("Servizio", s).lower() for s in (services or []) if str(s).strip()]
        known = _KNOWN_SERVICES.get(prov)
        if known and clean_svcs:
            unknown = [s for s in clean_svcs if s not in known]
            clean_svcs = [s for s in clean_svcs if s in known]
            if unknown:
                log("WARN", f"[Prowler] Servizi inesistenti per {prov.upper()}, ignorati: {', '.join(unknown)}.")
                if not clean_svcs and not comp:
                    raise ValueError(f"Nessun servizio valido per {prov.upper()}. Disponibili: {', '.join(sorted(known))}.")
        if comp:
            # Mutually exclusive in Prowler: with both it exits without checking anything
            args.extend(["--compliance", comp])
            if clean_svcs:
                log("WARN", "[Prowler] Con un framework di compliance vengono verificati tutti i suoi controlli: filtro servizi ignorato.")
                clean_svcs = []
        elif clean_svcs:
            args.extend(["--service", *clean_svcs])

        timeout = _timeout_seconds()
        log("INFO", f"[Prowler] Avvio audit Cloud Security su provider={prov.upper()}...")
        result = await run_process(args, timeout=timeout, env=env, cwd=str(work), should_stop=should_stop)
        if result.stopped:
            st.degrade("partial", "Prowler interrotto dall'utente")
        if result.timed_out:
            reason = f"Prowler interrotto dopo {int(timeout // 60)} minuti: risultati parziali"
            st.degrade("partial", reason)
            log("WARN", f"[Prowler] {reason}.")

        error_text = _redact(result.error_tail(400) or result.text.strip()[-400:], creds)
        files = sorted(out_dir.rglob("*.ocsf.json"))
        raw_ocsf = files[0].read_text(encoding="utf-8", errors="replace") if files else ""
        posture, findings = parse_prowler_ocsf_json(raw_ocsf, prov, compliance=comp, services=clean_svcs)
        if posture["total_checks"] == 0:
            raise RuntimeError(f"Prowler non ha prodotto alcun risultato (exit {result.returncode}): {error_text or 'nessun dettaglio'}")
        if posture["truncated"]:
            st.degrade("partial", "Output Prowler troncato")
        # 3 is the documented exit code for "some checks failed"
        if result.returncode not in (0, 3) and not (result.timed_out or result.stopped):
            st.degrade("partial", f"Prowler terminato con exit {result.returncode}: {error_text[:200]}")
        st.findings = len(findings)
        rate = "n/d" if posture["pass_rate"] is None else f"{posture['pass_rate']}%"
        log("INFO", f"[Prowler] Completato: {posture['passed']} PASS, {posture['failed']} FAIL (Pass Rate {rate}).")
        return posture, findings
    finally:
        shutil.rmtree(work, ignore_errors=True)


def start_cloud_scan_in_background(scan_id: int, cloud_payload: Dict[str, Any]) -> None:
    """Launch an async Prowler Cloud Security scan on a daemon thread updating SQLite progress."""
    start_in_background(scan_id, lambda run: _run_cloud_scan_pipeline(run, cloud_payload))


async def _run_cloud_scan_pipeline(run: ScanRun, cloud_payload: Dict[str, Any]) -> None:
    provider = str(cloud_payload.get("provider") or "aws").lower()
    status = EngineStatus()
    run.progress(10, f"Scansione CSPM Prowler ({provider.upper()}) in corso...")
    try:
        posture, findings = await run_prowler_scan(
            provider=provider,
            credentials=cloud_payload.get("credentials") or {},
            region=str(cloud_payload.get("region") or ""),
            compliance=str(cloud_payload.get("compliance") or ""),
            services=cloud_payload.get("services") or [],
            severities=cloud_payload.get("severities") or [],
            log_callback=run.log,
            status=status,
            should_stop=run.stopped,
        )
    except (ValueError, RuntimeError, OSError) as exc:
        run.check_stop()
        run.log("ERROR", f"[Prowler] Audit fallito: {exc}")
        status.degrade("failed", str(exc)[:400])
        await run.finish([], [], {"engines_used": ["prowler"]}, {"prowler": status}, "")
        return

    run.progress(82, "Salvataggio finding & calcolo Cloud Posture...")
    run.save_findings(findings, "prowler")
    run.check_stop()

    rate = "n/d" if posture["pass_rate"] is None else f"{posture['pass_rate']}%"
    hosts = [{
        "ip": posture["account"] if posture["account"] != "-" else f"{provider}-cloud",
        "hostname": f"{provider.upper()} Cloud ({posture['compliance']})",
        "os": f"Cloud Account / Pass Rate {rate}",
        "ports": [],
    }]
    summary = {
        "total_hosts": 1,
        "up_hosts": 1,
        "total_ports": 0,
        "engines_used": ["prowler"],
        "cloud_posture": posture,
    }
    await run.finish(findings, hosts, summary, {"prowler": status}, "Audit Cloud Security completato")
