import os
import re
import hashlib
import secrets
import sys
import time
import json
import asyncio
import threading
import urllib.parse
import platform
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, Any, List, Optional

from fastapi import FastAPI, HTTPException, Query, Body, Response, Header, Request, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from backend.database import (
    init_db, seed_demo_data, get_db_connection, get_settings, update_settings,
    get_organizations, get_organization_by_id, create_organization,
    update_organization, delete_organization, get_scans, get_scan_by_id,
    get_findings_for_scan, update_finding_status, get_dashboard_stats,
    get_user_by_username, update_user_password, set_user_pending_totp,
    enable_user_totp, disable_user_totp, consume_totp_step, upgrade_password_hash, record_user_login,
    get_user_by_id, list_users, create_user, set_user_role, set_user_disabled, count_active_admins, delete_user,
    add_audit_event, get_audit_log, insert_findings, severity_counts, compute_risk,
    compare_scans, find_previous_scan, recover_interrupted_scans,
    create_agent, get_agents, get_agent_by_id, get_agent_by_token, delete_agent, update_agent_heartbeat,
    rotate_agent_token, create_ai_report, get_ai_reports, delete_ai_report,
    REPORTS_DIR as DB_REPORTS_DIR
)
from backend.auth import (
    hash_password, verify_password, password_needs_rehash, burn_password_check,
    generate_totp_secret, get_otpauth_uri, verify_totp_code, match_totp_step, generate_qr_svg_data_uri,
    create_session_token, verify_session_token, revoke_session_token,
    check_login_allowed, record_login_failure, record_login_success,
    check_totp_allowed, record_totp_failure, clear_totp_failures,
)
from backend.crypto import SecretKeyError, seal_value
from backend.notifier import NOTIFY_LEVELS, notify_scan_finished, send_webhook, validate_webhook_url
from backend.security import (
    BodySizeLimitMiddleware, apply_security_headers, client_ip, is_allowed, is_local_request,
    public_scan, redact_url_credentials,
)
from backend.scanners.nmap_engine import detect_nmap, get_nse_catalog, install_nmap
from backend.scanners.nuclei_engine import detect_nuclei, install_nuclei
from backend.scanners.zap_engine import detect_zap, install_zap
from backend.scanners.recon_engine import (
    detect_subfinder,
    install_subfinder,
    detect_httpx,
    install_httpx,
    detect_feroxbuster,
    install_feroxbuster,
    detect_subzy,
    install_subzy,
)
from backend.scanners.wordlists import list_wordlists, save_custom_wordlist, delete_custom_wordlist
from backend.scanners.prowler_engine import (
    CLOUD_PROVIDERS,
    COMPLIANCE_FRAMEWORKS,
    detect_prowler,
    install_prowler,
    encrypt_cloud_credentials,
    validate_cloud_credentials,
    decrypt_cloud_credentials,
    mask_cloud_credentials,
    start_cloud_scan_in_background,
)
from backend.scanners.internal_ad_engine import (
    NETEXEC_PROTOCOLS,
    NETEXEC_CHECKS,
    detect_internal_tools,
    install_internal_tool,
    list_network_interfaces,
    get_responder_session_status,
    start_responder_session,
    stop_responder_session,
    analyze_bloodhound_archive,
    analyze_azurehound_json,
    start_internal_ad_scan_in_background,
    EXPORTS_DIR as INTERNAL_EXPORTS_DIR,
)
from backend.scanners.tor_engine import (
    detect_tor,
    install_tor,
    ensure_tor_running,
    stop_tor_daemon,
    rotate_tor_circuit,
    get_proxy_exit_ip,
    validate_proxy_url,
)
from backend.scanners.engine_bootstrap import get_bootstrap_state, start_engine_bootstrap_background
from backend.scanners.deduplicator import consolidate_findings
from backend.scanners.orchestrator import start_scan_in_background, stop_scan, store_ephemeral_scan_secrets
from backend.scanners.nat_guard import check_targets_nat_loopback
from backend.scanners.common import parse_targets
from backend.probe_packager import build_windows_msi, build_linux_sh
from backend.ai_engine import test_ai_connection, analyze_findings
from backend.report_engine import generate_html_report
from backend.export_engine import (
    export_scan_results_csv,
    export_scan_results_txt,
    export_scan_results_json,
    export_scan_results_sarif,
    generate_pdf_document,
    generate_docx_report,
)
from backend.scheduler import build_trigger, init_scheduler, shutdown_scheduler, reload_schedules, trigger_schedule_now

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIST = BASE_DIR / "frontend" / "dist"
APP_VERSION = "1.1.0"
MIN_PASSWORD_LENGTH = 12
_DOCS_ENABLED = os.getenv("URIELSCAN_ENABLE_DOCS", "").strip().lower() in ("1", "true", "yes")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    init_db()
    interrupted = recover_interrupted_scans()
    if interrupted:
        print(f"[STARTUP] {interrupted} scan(s) interrupted by the previous shutdown marked as failed.")
    init_scheduler()
    start_engine_bootstrap_background()
    yield
    # Shutdown
    shutdown_scheduler()
    await stop_tor_daemon()


app = FastAPI(
    title="UrielScan API",
    description="Backend ad alte prestazioni per Vulnerability Scanner di Rete e Web Purple Team",
    version=APP_VERSION,
    lifespan=lifespan,
    # The interactive API docs describe every endpoint: off unless asked for
    docs_url="/docs" if _DOCS_ENABLED else None,
    redoc_url=None,
    openapi_url="/openapi.json" if _DOCS_ENABLED else None,
)

_PUBLIC_API_PATHS = {
    "/api/system/status",
    "/api/auth/login",
    "/api/auth/verify-2fa",
    "/api/auth/logout",
}


# Allowed while the password chosen by somebody else (installer or administrator) is still in use
_PASSWORD_CHANGE_PATHS = {"/api/auth/me", "/api/auth/change-password", "/api/auth/logout"}


def _session_user(authorization: Optional[str]) -> Optional[Dict[str, Any]]:
    """Account behind a Bearer token, or None when the session is invalid, revoked or superseded."""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    decoded = verify_session_token(authorization[7:].strip(), allow_temp=False)
    user = get_user_by_username(str(decoded.get("sub") or "")) if decoded else None
    if not user or user["disabled"] or int(decoded.get("tv") or 0) != user["token_version"]:
        return None
    return user


def _is_audited(method: str, path: str) -> bool:
    if path.startswith("/api/auth/"):
        return False  # logged with more detail by the endpoints themselves
    return method not in ("GET", "HEAD", "OPTIONS") or path.endswith(("/export", "/download")) or "/exports/" in path


@app.middleware("http")
async def enforce_api_auth_and_security_headers(request: Request, call_next):
    path = request.url.path
    user: Optional[Dict[str, Any]] = None
    denied: Optional[Response] = None

    # Authentication on every /api/* endpoint except public and probe routes (these check X-Agent-Token)
    if request.method != "OPTIONS" and path.startswith("/api/") and not path.startswith("/api/agent/"):
        user = _session_user(request.headers.get("authorization"))
        if path not in _PUBLIC_API_PATHS:
            if not user:
                denied = JSONResponse(status_code=401, content={"detail": "Invalid or expired session."})
            elif user["must_change_password"] and path not in _PASSWORD_CHANGE_PATHS:
                denied = JSONResponse(status_code=403, content={"detail": "password_change_required"})
            elif not is_allowed(user["role"], request.method, path):
                denied = JSONResponse(status_code=403, content={
                    "detail": "Il tuo ruolo non consente questa operazione. / Your role does not allow this operation."
                })
    request.state.user = user

    response = denied or await call_next(request)
    if user and _is_audited(request.method, path):
        add_audit_event(f"{request.method} {path}", user["username"], client_ip(request), status=response.status_code)
    apply_security_headers(request, response.headers, response.status_code)
    return response


@app.exception_handler(SecretKeyError)
async def secret_key_error_handler(request: Request, exc: SecretKeyError):
    return JSONResponse(status_code=500, content={"detail": str(exc)})


# Enable restricted CORS (registered after http middleware so CORS wraps outer layer cleanly)
_CORS_ORIGINS = [
    o.strip()
    for o in os.getenv(
        "URIELSCAN_CORS_ORIGINS",
        "http://localhost:8000,http://127.0.0.1:8000,http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(BodySizeLimitMiddleware)


# ==========================================
# PYDANTIC SCHEMAS
# ==========================================

class LoginRequest(BaseModel):
    username: str = Field(..., max_length=120)
    password: str = Field(..., max_length=1024)

class Verify2FARequest(BaseModel):
    temp_token: str = Field(..., max_length=2048)
    code: str = Field(..., max_length=16)

class Enable2FARequest(BaseModel):
    code: str

class Disable2FARequest(BaseModel):
    password: str
    code: str

class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., max_length=1024)
    new_password: str = Field(..., max_length=1024)

class UserCreateModel(BaseModel):
    username: str = Field(..., pattern=r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$")
    password: str = Field(..., max_length=1024)
    role: str = Field("analyst", pattern="^(admin|analyst|viewer)$")

class UserUpdateModel(BaseModel):
    role: Optional[str] = Field(None, pattern="^(admin|analyst|viewer)$")
    disabled: Optional[bool] = None
    password: Optional[str] = Field(None, max_length=1024)
    reset_2fa: Optional[bool] = None

class WebhookTestModel(BaseModel):
    url: Optional[str] = Field("", max_length=2000)

class SettingsModel(BaseModel):
    scanner_company_name: Optional[str] = None
    scanner_company_logo: Optional[str] = None
    scanner_company_email: Optional[str] = None
    scanner_company_website: Optional[str] = None
    scanner_company_address: Optional[str] = None
    report_footer: Optional[str] = None
    ai_provider: Optional[str] = None
    ai_api_key: Optional[str] = None
    clear_ai_api_key: Optional[bool] = None
    ai_model: Optional[str] = None
    ai_base_url: Optional[str] = None
    notify_webhook_url: Optional[str] = Field(None, max_length=2000)
    clear_notify_webhook: Optional[bool] = None
    notify_min_severity: Optional[str] = None
    # Frontend aliases
    company_name: Optional[str] = None
    contact_email: Optional[str] = None
    website: Optional[str] = None
    logo_url: Optional[str] = None
    provider: Optional[str] = None
    api_key: Optional[str] = None
    model: Optional[str] = None
    base_url: Optional[str] = None


class OrganizationCreateModel(BaseModel):
    name: str = Field(..., min_length=1)
    industry: Optional[str] = ""
    contact_name: Optional[str] = ""
    contact_email: Optional[str] = ""
    logo_data: Optional[str] = ""
    logo_url: Optional[str] = ""
    target_scope: Optional[str] = ""
    description: Optional[str] = ""
    notes: Optional[str] = ""


class OrganizationUpdateModel(BaseModel):
    name: Optional[str] = None
    industry: Optional[str] = None
    contact_name: Optional[str] = None
    contact_email: Optional[str] = None
    logo_data: Optional[str] = None
    logo_url: Optional[str] = None
    target_scope: Optional[str] = None
    description: Optional[str] = None
    notes: Optional[str] = None


class ScanCreateModel(BaseModel):
    org_id: int | str
    name: str = Field(..., min_length=1)
    targets: str = Field(..., min_length=1)
    scan_profile: Optional[str] = "standard"
    scan_type: Optional[str] = None
    engines: Optional[List[str]] = ["native"]
    config: Optional[Dict[str, Any]] = {}
    nmap_args: Optional[str] = None
    nse_scripts: Optional[List[str]] = None
    nuclei_tags: Optional[List[str]] = None
    nuclei_severity: Optional[List[str]] = None
    web_checks: Optional[List[str]] = None
    zap_mode: Optional[str] = "baseline"
    agent_id: Optional[int | str] = None
    onion_mode: Optional[bool] = False
    proxy_url: Optional[str] = None
    enable_subdomain_enum: Optional[bool] = False
    subdomain_wordlist: Optional[str] = "n0kovo"
    subdomain_checks: Optional[List[str]] = None
    cascade_subdomains: Optional[bool] = True
    cascade_limit: Optional[int] = 20
    enable_dir_enum: Optional[bool] = False
    dir_wordlist: Optional[str] = "dirbuster_medium"
    dir_extensions: Optional[str] = ""
    dir_recursion: Optional[bool] = False
    dir_max_depth: Optional[int] = 2
    dir_rate_limit: Optional[int] = 100
    dir_time_limit: Optional[int] = 180
    enable_tech_fingerprint: Optional[bool] = True
    enable_cve_intel: Optional[bool] = True
    enable_external_osint: Optional[bool] = True
    internal_ad_config: Optional[Dict[str, Any]] = None


class ProxyTestRequest(BaseModel):
    proxy_url: str = Field(..., min_length=1)


class AgentCreateModel(BaseModel):
    org_id: int | str
    name: str = Field(..., min_length=1)


class ProbeInstallerRequest(BaseModel):
    platform: str = Field(..., pattern="^(windows_msi|linux_sh)$")
    server_url: Optional[str] = None
    token: Optional[str] = None
    rotate: bool = False
    insecure: bool = False
    interval: int = Field(5, ge=2, le=300)


class CloudProfileCreateModel(BaseModel):
    org_id: int | str
    name: str = Field(..., min_length=1, max_length=120)
    provider: str = Field(..., min_length=2, max_length=32)
    credentials: Dict[str, Any] = Field(default_factory=dict)
    region: Optional[str] = ""


class CloudScanCreateModel(BaseModel):
    org_id: int | str
    name: str = Field(..., min_length=1, max_length=160)
    provider: str = Field(..., min_length=2, max_length=32)
    profile_id: Optional[int | str] = None
    credentials: Optional[Dict[str, Any]] = None
    region: Optional[str] = ""
    compliance: Optional[str] = ""
    services: Optional[List[str]] = None
    severities: Optional[List[str]] = None


class InternalADScanCreateModel(BaseModel):
    org_id: int | str
    name: str = Field(..., min_length=1, max_length=160)
    targets: str = Field("", max_length=500)
    domain: Optional[str] = ""
    username: Optional[str] = ""
    password: Optional[str] = ""
    enable_netexec: bool = True
    netexec_protocols: List[str] = Field(default_factory=lambda: ["smb", "ldap"])
    netexec_checks: List[str] = Field(default_factory=lambda: ["smb_signing", "smbv1", "null_shares", "ldap_anon"])
    enable_enum4linux: bool = False
    enable_bloodhound: bool = False
    enable_azurehound: bool = False
    azure_tenant_id: Optional[str] = ""
    azure_client_id: Optional[str] = ""
    azure_client_secret: Optional[str] = ""
    enable_responder: bool = False
    responder_mode: str = "passive"
    responder_active_authorized: bool = False
    responder_duration_sec: int = 30
    responder_interface: Optional[str] = ""


class ResponderStartModel(BaseModel):
    mode: str = "passive"
    active_authorized: bool = False
    interface: str = "all"
    bind_ip: str = "0.0.0.0"
    protocols: Optional[Dict[str, bool]] = None
    options: Optional[Dict[str, bool]] = None


class ProbeHeartbeatModel(BaseModel):
    hostname: Optional[str] = ""
    ip_address: Optional[str] = ""
    os_info: Optional[str] = ""
    engines: Optional[Dict[str, Any]] = {}
    version: Optional[str] = "1.0.0"


class ProbeProgressModel(BaseModel):
    progress: int = Field(0, ge=0, le=100)
    current_task: Optional[str] = ""
    logs: Optional[List[Dict[str, Any]]] = None
    logs_json: Optional[Any] = None


class ProbeResultsModel(BaseModel):
    hosts: Optional[List[Dict[str, Any]]] = []
    logs: Optional[List[Dict[str, Any]]] = []
    findings: Optional[List[Dict[str, Any]]] = []
    status: Optional[str] = Field(None, pattern="^(completed|failed)$")
    error: Optional[str] = None
    engine_status: Optional[Dict[str, Dict[str, Any]]] = None
    hosts_json: Optional[Any] = None
    logs_json: Optional[Any] = None
    summary: Optional[Dict[str, Any]] = None


class FindingStatusUpdateModel(BaseModel):
    status: str = Field(..., pattern="^(open|in_progress|resolved|false_positive)$")


class AIAnalyzeRequest(BaseModel):
    scan_id: Optional[int | str] = None
    finding_ids: Optional[List[int | str]] = None
    mode: Optional[str] = "purple_team"
    prompt: Optional[str] = ""
    extra_prompt: Optional[str] = ""
    lang: Optional[str] = Field("en", pattern="^(en|it)$")


class ReportGenerateRequest(BaseModel):
    scan_id: int | str
    classification: Optional[str] = "CONFIDENTIAL - PURPLE TEAM ASSESSMENT"
    title: Optional[str] = None
    lang: Optional[str] = Field("en", pattern="^(en|it)$")


class ReportExportRequest(BaseModel):
    scan_id: int | str
    format: str = Field("docx", pattern="^(pdf|docx|html)$")
    report_title: Optional[str] = None
    classification: Optional[str] = "CONFIDENTIAL - PURPLE TEAM ASSESSMENT"
    executive_notes: Optional[str] = ""
    include_ai: bool = True
    include_evidence: bool = True
    include_host_topology: bool = True
    lang: Optional[str] = Field("en", pattern="^(en|it)$")


class ScheduleCreateModel(BaseModel):
    org_id: int | str
    name: str = Field(..., min_length=1)
    targets: str = Field(..., min_length=1)
    profile: Optional[str] = None
    frequency: Optional[str] = "weekly"
    cron_expr: Optional[str] = None
    time_of_day: Optional[str] = "02:00"
    day_of_week: Optional[str | int] = "MON"
    day_of_month: Optional[int] = Field(1, ge=1, le=28)
    scan_config: Optional[Dict[str, Any]] = {}
    enabled: Optional[bool] = True


class ScheduleUpdateModel(BaseModel):
    name: Optional[str] = None
    targets: Optional[str] = None
    profile: Optional[str] = None
    frequency: Optional[str] = None
    cron_expr: Optional[str] = None
    time_of_day: Optional[str] = None
    day_of_week: Optional[str | int] = None
    day_of_month: Optional[int] = Field(None, ge=1, le=28)
    scan_config: Optional[Dict[str, Any]] = None
    enabled: Optional[bool] = None


def _parse_int_id(val: Any) -> int:
    """Accept 12, "12" or a prefixed id such as "scan-12". Anything else is refused: guessing would hit another record."""
    if isinstance(val, int) and not isinstance(val, bool) and 0 <= val < 2**63:
        return val
    match = re.fullmatch(r"(?:[A-Za-z]+[-_])?([0-9]{1,18})", str(val).strip()) if isinstance(val, str) else None
    if not match:
        raise HTTPException(status_code=422, detail="Identificativo non valido. / Invalid identifier.")
    return int(match[1])


def _parse_optional_id(val: Any) -> Optional[int]:
    """Filters: empty or "ALL" means no filter."""
    if val is None or str(val).strip() == "" or str(val).strip().upper() == "ALL":
        return None
    return _parse_int_id(val)


def _require_organization(org_id: Any, status: int = 404) -> Dict[str, Any]:
    org = get_organization_by_id(_parse_int_id(org_id))
    if not org:
        raise HTTPException(status_code=status, detail="Organizzazione non trovata. / Organization not found.")
    return org


def _delete_scan_artifacts(where: str = "1=1", params: tuple = ()) -> None:
    """Remove from disk the reports and identity exports of the scans about to be deleted."""
    conn = get_db_connection()
    scan_ids = [r["id"] for r in conn.execute(f"SELECT id FROM scans WHERE {where};", params).fetchall()]
    paths = [
        r["file_path"] for r in
        conn.execute(f"SELECT file_path FROM reports WHERE scan_id IN (SELECT id FROM scans WHERE {where});", params).fetchall()
    ]
    conn.close()
    reports_root = DB_REPORTS_DIR.resolve()
    targets = [Path(p) for p in paths if p and Path(p).resolve().is_relative_to(reports_root)]
    for sid in scan_ids:
        targets += INTERNAL_EXPORTS_DIR.glob(f"scan_{sid}.zip")
        targets += INTERNAL_EXPORTS_DIR.glob(f"scan_{sid}_*.zip")
    for path in targets:
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            print(f"[CLEANUP] {path.name}: {exc}")


_INVENTORY_LOCK = threading.Lock()
_INVENTORY: Dict[str, Any] = {"at": 0.0, "engines": {}}
_INVENTORY_TTL_SEC = 60


def _engine_inventory() -> Dict[str, Any]:
    """Detecting engines runs external programs: do it in a thread, one caller at a time, and remember the answer."""
    with _INVENTORY_LOCK:
        if time.monotonic() - _INVENTORY["at"] > _INVENTORY_TTL_SEC or not _INVENTORY["engines"]:
            _INVENTORY["engines"] = {
                "nmap": detect_nmap(),
                "nuclei": detect_nuclei(),
                "zap": detect_zap(),
                "subfinder": detect_subfinder(),
                "httpx": detect_httpx(),
                "feroxbuster": detect_feroxbuster(),
                "subzy": detect_subzy(),
                "prowler": detect_prowler(),
            }
            _INVENTORY["at"] = time.monotonic()
        return {**_INVENTORY["engines"], "tor": detect_tor()}


def _forget_inventory() -> None:
    _INVENTORY["at"] = 0.0
    _INVENTORY["engines"] = {}


async def _install_and_refresh(installer: Any) -> Any:
    try:
        return await installer()
    finally:
        _forget_inventory()


# ==========================================
# 1. SYSTEM & TOOL DISCOVERY ENDPOINTS
# ==========================================

def _default_password_active() -> bool:
    user = get_user_by_username("admin")
    return bool(user and user["must_change_password"] and verify_password("admin", user["salt"], user["password_hash"]))


@app.get("/api/system/status")
async def get_system_status(request: Request):
    if not request.state.user:
        # Anonymous callers learn that the service is up, nothing else
        hint = is_local_request(request) and await asyncio.to_thread(_default_password_active)
        return {"status": "healthy", "setup_hint": hint}

    bootstrap = get_bootstrap_state()
    if bootstrap.get("running"):
        _forget_inventory()
    inventory = await asyncio.to_thread(_engine_inventory)
    return {
        "status": "healthy",
        "version": APP_VERSION,
        "setup_hint": False,
        "system": {
            "os": platform.system(),
            "os_release": platform.release(),
            "architecture": platform.machine(),
            "python_version": sys.version.split()[0]
        },
        "engines": {
            "native": {
                "installed": True,
                "version": APP_VERSION,
                "features": ["TCP Port Scan", "Banner Grab", "SSL/TLS Inspection", "Web Security Headers", "CORS Misconfig", "Sensitive Endpoints Discovery"]
            },
            **inventory,
        },
        "bootstrap": bootstrap,
    }


@app.post("/api/system/install-nmap")
async def install_nmap_endpoint():
    return await _install_and_refresh(install_nmap)


@app.post("/api/system/install-nuclei")
async def install_nuclei_endpoint():
    return await _install_and_refresh(install_nuclei)


@app.post("/api/system/install-zap")
async def install_zap_endpoint():
    return await _install_and_refresh(install_zap)


@app.post("/api/system/install-subfinder")
async def install_subfinder_endpoint():
    return await _install_and_refresh(install_subfinder)


@app.post("/api/system/install-httpx")
async def install_httpx_endpoint():
    return await _install_and_refresh(install_httpx)


@app.post("/api/system/install-feroxbuster")
async def install_feroxbuster_endpoint():
    return await _install_and_refresh(install_feroxbuster)


@app.post("/api/system/install-subzy")
async def install_subzy_endpoint():
    return await _install_and_refresh(install_subzy)


@app.post("/api/system/install-prowler")
async def install_prowler_endpoint():
    return await _install_and_refresh(install_prowler)


@app.get("/api/cloud/catalog")
async def get_cloud_catalog_endpoint():
    return {
        "engine": await asyncio.to_thread(detect_prowler),
        "providers": CLOUD_PROVIDERS,
        "compliances": COMPLIANCE_FRAMEWORKS,
    }


@app.get("/api/cloud/profiles")
async def list_cloud_profiles_endpoint(org_id: Optional[str] = Query(None)):
    conn = get_db_connection()
    oid = _parse_optional_id(org_id)
    if oid is not None:
        rows = conn.execute(
            """
            SELECT cp.*, o.name AS org_name
            FROM cloud_profiles cp
            LEFT JOIN organizations o ON cp.org_id = o.id
            WHERE cp.org_id = ?
            ORDER BY cp.created_at DESC;
            """,
            (oid,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT cp.*, o.name AS org_name
            FROM cloud_profiles cp
            LEFT JOIN organizations o ON cp.org_id = o.id
            ORDER BY cp.created_at DESC;
            """
        ).fetchall()
    conn.close()

    out: List[Dict[str, Any]] = []
    for r in rows:
        creds = decrypt_cloud_credentials(r["credentials_enc"])
        out.append({
            "id": str(r["id"]),
            "org_id": str(r["org_id"]),
            "org_name": r["org_name"] or "",
            "name": r["name"],
            "provider": r["provider"],
            "region": r["region"] or "",
            "credentials_masked": mask_cloud_credentials(creds),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        })
    return out


@app.post("/api/cloud/profiles", status_code=201)
async def create_cloud_profile_endpoint(payload: CloudProfileCreateModel):
    org = _require_organization(payload.org_id)
    oid = org["id"]
    prov = payload.provider.strip().lower()
    if prov not in CLOUD_PROVIDERS:
        raise HTTPException(status_code=400, detail="Provider Cloud non supportato.")
    clean_creds = {str(k): str(v) for k, v in (payload.credentials or {}).items() if v is not None and str(v).strip() != ""}
    try:
        validate_cloud_credentials(prov, clean_creds)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)[:300])
    enc = encrypt_cloud_credentials(clean_creds)
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    with conn:
        cur = conn.execute(
            """
            INSERT INTO cloud_profiles (org_id, name, provider, credentials_enc, region, metadata_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, '{}', ?, ?);
            """,
            (oid, payload.name.strip(), prov, enc, (payload.region or "").strip(), now_iso, now_iso),
        )
        pid = cur.lastrowid
    conn.close()
    return {
        "id": str(pid),
        "org_id": str(oid),
        "org_name": org.get("name", ""),
        "name": payload.name.strip(),
        "provider": prov,
        "region": (payload.region or "").strip(),
        "credentials_masked": mask_cloud_credentials(clean_creds),
        "created_at": now_iso,
        "updated_at": now_iso,
    }


@app.delete("/api/cloud/profiles/{profile_id}")
async def delete_cloud_profile_endpoint(profile_id: str):
    pid = _parse_int_id(profile_id)
    conn = get_db_connection()
    with conn:
        cur = conn.execute("DELETE FROM cloud_profiles WHERE id = ?;", (pid,))
    conn.close()
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="Profilo Cloud non trovato.")
    return {"success": True, "deleted_id": str(pid)}


@app.post("/api/cloud/scans", status_code=201)
async def create_cloud_scan_endpoint(payload: CloudScanCreateModel):
    org = _require_organization(payload.org_id)
    oid = org["id"]
    prov = payload.provider.strip().lower()
    if prov not in CLOUD_PROVIDERS:
        raise HTTPException(status_code=400, detail="Provider Cloud non supportato.")

    creds: Dict[str, Any] = {}
    region = (payload.region or "").strip()
    if payload.profile_id is not None and str(payload.profile_id).strip() != "":
        pid = _parse_int_id(payload.profile_id)
        conn = get_db_connection()
        row = conn.execute("SELECT * FROM cloud_profiles WHERE id = ? AND org_id = ?;", (pid, oid)).fetchone()
        conn.close()
        if not row:
            raise HTTPException(status_code=404, detail="Profilo Cloud salvato non trovato.")
        creds = decrypt_cloud_credentials(row["credentials_enc"])
        if not region:
            region = row["region"] or ""

    if payload.credentials:
        for k, v in payload.credentials.items():
            if v is not None and str(v).strip() != "":
                creds[str(k)] = str(v)

    comp = (payload.compliance or "").strip()
    target_label = f"{prov.upper()} ({comp or 'Full Audit'})"
    cfg = {
        "provider": prov,
        "compliance": comp,
        "services": payload.services or [],
        "severities": payload.severities or [],
        "region": region,
        "profile_id": str(payload.profile_id) if payload.profile_id is not None else None,
    }
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    with conn:
        cur = conn.execute(
            """
            INSERT INTO scans (org_id, name, targets, scan_profile, engines_json, config_json, status, progress, current_task, started_at)
            VALUES (?, ?, ?, 'Cloud Security (Prowler)', ?, ?, 'running', 0, 'Inizializzazione audit Prowler...', ?);
            """,
            (oid, payload.name.strip(), target_label, json.dumps(["prowler"]), json.dumps(cfg), now_iso),
        )
        scan_id = cur.lastrowid
    conn.close()

    start_cloud_scan_in_background(
        scan_id,
        {
            "provider": prov,
            "credentials": creds,
            "region": region,
            "compliance": comp,
            "services": payload.services or [],
            "severities": payload.severities or [],
        },
    )
    return public_scan(get_scan_by_id(scan_id))


@app.get("/api/internal/catalog")
async def get_internal_catalog_endpoint():
    return {
        "tools": await asyncio.to_thread(detect_internal_tools),
        "netexec_protocols": NETEXEC_PROTOCOLS,
        "netexec_checks": NETEXEC_CHECKS,
    }


@app.get("/api/internal/interfaces")
async def get_internal_interfaces_endpoint():
    return {"interfaces": await asyncio.to_thread(list_network_interfaces)}


@app.get("/api/internal/responder/status")
async def get_responder_status_endpoint():
    return get_responder_session_status()


@app.post("/api/internal/responder/start")
async def start_responder_endpoint(payload: ResponderStartModel):
    try:
        return await asyncio.to_thread(
            start_responder_session,
            mode=payload.mode,
            active_authorized=payload.active_authorized,
            interface=payload.interface,
            bind_ip=payload.bind_ip,
            protocols=payload.protocols,
            options=payload.options,
        )
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/internal/responder/stop")
async def stop_responder_endpoint():
    return await asyncio.to_thread(stop_responder_session)


@app.post("/api/internal/install/{tool_name}")
async def install_internal_tool_endpoint(tool_name: str):
    if tool_name.lower() not in ("netexec", "bloodhound", "azurehound", "enum4linux_ng"):
        raise HTTPException(status_code=400, detail="Tool Internal/AD non supportato per l'installazione.")
    return await install_internal_tool(tool_name.lower())


@app.post("/api/internal/scans", status_code=201)
async def create_internal_ad_scan_endpoint(payload: InternalADScanCreateModel):
    org = _require_organization(payload.org_id)
    oid = org["id"]

    if payload.enable_responder and payload.responder_mode.strip().lower() == "active" and not payload.responder_active_authorized:
        raise HTTPException(
            status_code=400,
            detail="Responder Active Mode richiede l'esplicita conferma di autorizzazione del cliente.",
        )

    engines_used = []
    if payload.enable_netexec:
        engines_used.append("netexec")
    if payload.enable_enum4linux:
        engines_used.append("enum4linux_ng")
    if payload.enable_bloodhound:
        engines_used.append("bloodhound")
    if payload.enable_azurehound:
        engines_used.append("azurehound")
    if payload.enable_responder:
        engines_used.append("responder")
    if not engines_used:
        engines_used.append("internal_ad")

    cfg = {
        "domain": payload.domain or "",
        "enable_netexec": payload.enable_netexec,
        "netexec_protocols": payload.netexec_protocols,
        "netexec_checks": payload.netexec_checks,
        "enable_enum4linux": payload.enable_enum4linux,
        "enable_bloodhound": payload.enable_bloodhound,
        "enable_azurehound": payload.enable_azurehound,
        "enable_responder": payload.enable_responder,
        "responder_mode": payload.responder_mode,
        "responder_active_authorized": payload.responder_active_authorized,
        "responder_duration_sec": payload.responder_duration_sec,
    }
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    with conn:
        cur = conn.execute(
            """
            INSERT INTO scans (org_id, name, targets, scan_profile, engines_json, config_json, status, progress, current_task, started_at)
            VALUES (?, ?, ?, 'Internal & AD Security', ?, ?, 'running', 0, 'Inizializzazione audit Internal & AD...', ?);
            """,
            (oid, payload.name.strip(), payload.targets or payload.domain or "Internal LAN", json.dumps(engines_used), json.dumps(cfg), now_iso),
        )
        scan_id = cur.lastrowid
    conn.close()

    start_internal_ad_scan_in_background(scan_id, payload.model_dump())
    return public_scan(get_scan_by_id(scan_id))


@app.post("/api/internal/analyze-upload", status_code=201)
async def analyze_internal_identity_upload_endpoint(
    org_id: str = Form(...),
    name: str = Form("Identity Graph Analysis"),
    kind: str = Form("auto"),
    file: UploadFile = File(...),
):
    org = _require_organization(org_id)
    oid = org["id"]

    raw_bytes = await file.read(50 * 1024 * 1024 + 1)
    if not raw_bytes or len(raw_bytes) > 50 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File vuoto o superiore al limite di 50 MB.")

    fname = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(file.filename or "upload.json").name)[-120:] or "upload.json"
    detected_kind = (kind or "auto").strip().lower()
    if detected_kind == "auto":
        detected_kind = "azurehound" if ("azurehound" in fname.lower() or b"AZTenant" in raw_bytes[:5000] or b"AZRoleAssignment" in raw_bytes[:5000]) else "bloodhound"

    if detected_kind not in ("azurehound", "bloodhound"):
        raise HTTPException(status_code=400, detail="Tipo di file non supportato. / Unsupported file kind.")
    analyzer = analyze_azurehound_json if detected_kind == "azurehound" else analyze_bloodhound_archive
    try:
        graph_summary, findings = await asyncio.to_thread(analyzer, raw_bytes, fname)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"File non leggibile / Unreadable file: {str(exc)[:200] or type(exc).__name__}")
    internal_summary: Dict[str, Any] = {detected_kind: graph_summary, "export_available": True}
    eng_tag = [detected_kind]
    if detected_kind == "azurehound":
        target_lbl = f"Entra ID ({graph_summary.get('tenant', 'Upload')})"
    else:
        target_lbl = f"AD ({graph_summary.get('domain', 'Upload')})"

    counts = severity_counts(findings)
    now_iso = datetime.now(timezone.utc).isoformat()

    summary = {
        "total_hosts": 1, "up_hosts": 1, "total_ports": 0,
        "total_findings": len(findings),
        **counts,
        **compute_risk(counts),
        "engines_used": eng_tag,
        "engine_status": {detected_kind: {"status": "ok", "reason": "", "findings": len(findings)}},
        "internal_ad": internal_summary,
    }
    conn = get_db_connection()
    with conn:
        cur = conn.execute(
            """
            INSERT INTO scans (org_id, name, targets, scan_profile, engines_json, config_json, status, progress, current_task, started_at, completed_at, hosts_json, summary_json)
            VALUES (?, ?, ?, 'Internal & AD Security (Upload)', ?, ?, 'completed', 100, 'Analisi grafo completata', ?, ?, '[]', ?);
            """,
            (oid, name.strip(), target_lbl, json.dumps(eng_tag), json.dumps({"upload_kind": detected_kind, "filename": fname}), now_iso, now_iso, json.dumps(summary)),
        )
        scan_id = cur.lastrowid
        insert_findings(conn, scan_id, oid, findings, detected_kind)
    conn.close()

    INTERNAL_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    export_zip = INTERNAL_EXPORTS_DIR / f"scan_{scan_id}.zip"
    if fname.lower().endswith(".zip") or raw_bytes[:2] == b"PK":
        export_zip.write_bytes(raw_bytes)
    else:
        import zipfile
        with zipfile.ZipFile(export_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(fname, raw_bytes)

    return public_scan(get_scan_by_id(scan_id))


@app.get("/api/internal/exports/{scan_id}")
async def download_internal_export_endpoint(scan_id: str):
    sid = _parse_int_id(scan_id)
    zpath = next(iter(sorted([*INTERNAL_EXPORTS_DIR.glob(f"scan_{sid}.zip"), *INTERNAL_EXPORTS_DIR.glob(f"scan_{sid}_*.zip")])), None)
    if not zpath:
        raise HTTPException(status_code=404, detail="Archivio export BloodHound/AzureHound non trovato per questa scansione.")
    return FileResponse(zpath, media_type="application/zip", filename=f"urielscan_ad_{zpath.name}")


@app.get("/api/wordlists")
async def get_wordlists_endpoint():
    return list_wordlists()


@app.post("/api/wordlists/upload")
async def upload_wordlist_endpoint(
    category: str = Form(...),
    file: UploadFile = File(...),
):
    content = await file.read(64 * 1024 * 1024)
    try:
        saved = await asyncio.to_thread(save_custom_wordlist, category, file.filename or "custom.txt", content)
        return {"success": True, "wordlist": saved}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/wordlists/{category}/{filename}")
async def delete_wordlist_endpoint(category: str, filename: str):
    try:
        removed = delete_custom_wordlist(category, filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not removed:
        raise HTTPException(status_code=404, detail="Wordlist not found.")
    return {"success": True}


@app.post("/api/system/install-tor")
async def install_tor_endpoint():
    return await _install_and_refresh(install_tor)


@app.post("/api/system/tor/start")
async def start_tor_endpoint():
    res = await ensure_tor_running(timeout=90.0)
    if not res.get("ok"):
        raise HTTPException(status_code=500, detail=res.get("error", "Tor startup failed."))
    exit_info = await get_proxy_exit_ip(res["proxy_url"], timeout=15.0)
    return {**res, **exit_info, "tor": await asyncio.to_thread(detect_tor)}


@app.post("/api/system/tor/stop")
async def stop_tor_endpoint():
    res = await stop_tor_daemon()
    return {**res, "tor": await asyncio.to_thread(detect_tor)}


@app.post("/api/system/tor/new-identity")
async def tor_new_identity_endpoint():
    res = await ensure_tor_running(timeout=90.0)
    if not res.get("ok"):
        raise HTTPException(status_code=500, detail=res.get("error", "Tor is not running."))
    rot = await rotate_tor_circuit(int(res.get("control_port", 19051)))
    if not rot.get("ok"):
        raise HTTPException(status_code=500, detail=rot.get("error", "Circuit rotation failed."))
    exit_info = await get_proxy_exit_ip(res["proxy_url"], timeout=18.0)
    return {**rot, **exit_info, "tor": await asyncio.to_thread(detect_tor)}


@app.post("/api/system/proxy/test")
async def test_proxy_endpoint(payload: ProxyTestRequest):
    try:
        validated = validate_proxy_url(payload.proxy_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not validated:
        raise HTTPException(status_code=400, detail="Proxy URL is required.")
    return await get_proxy_exit_ip(validated, timeout=15.0)


@app.post("/api/system/install-all-engines")
async def install_all_engines_endpoint():
    started = start_engine_bootstrap_background(force=False, allow_in_test=True)
    return {"started": started, "bootstrap": get_bootstrap_state()}


@app.post("/api/system/reset-data")
async def reset_all_data(include_organizations: bool = Query(False)):
    from backend.scanners.orchestrator import STOP_FLAGS, stop_scan
    for sid in list(STOP_FLAGS.keys()):
        stop_scan(sid)
    await asyncio.to_thread(_delete_scan_artifacts)
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM findings;")
        conn.execute("DELETE FROM reports;")
        conn.execute("DELETE FROM ai_reports;")
        conn.execute("DELETE FROM scans;")
        if include_organizations:
            for table in ("schedules", "cloud_profiles", "agents", "organizations"):
                conn.execute(f"DELETE FROM {table};")
        # Ensure db_initialized stays marked so restart doesn't reseed
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('db_initialized', '1');")
    conn.close()
    reload_schedules()
    return {"success": True, "message": "Dati eliminati con successo.", "scans": 0, "findings": 0}


@app.post("/api/system/seed-demo")
async def seed_demo_endpoint():
    seed_demo_data()
    return {"success": True, "message": "Dati demo ripristinati con successo."}


# ==========================================
# AUTH & 2FA TOTP ENDPOINTS
# ==========================================

def _user_payload(user: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "totp_enabled": bool(user["totp_enabled"]),
        "must_change_password": bool(user["must_change_password"]),
    }


def _new_session(username: str) -> Dict[str, Any]:
    user = get_user_by_username(username)
    return {
        "token": create_session_token(user["username"], user["role"], token_version=user["token_version"]),
        "user": _user_payload(user),
    }


def _too_many_attempts(retry_after: int) -> HTTPException:
    return HTTPException(
        status_code=429,
        detail=f"Troppi tentativi falliti. Riprova tra {retry_after} secondi. / Too many failed attempts. Retry in {retry_after} seconds.",
        headers={"Retry-After": str(retry_after)},
    )


def _check_new_password(password: str, username: str, current: str = "") -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise HTTPException(status_code=400, detail=(
            f"La password deve contenere almeno {MIN_PASSWORD_LENGTH} caratteri. / "
            f"The password must be at least {MIN_PASSWORD_LENGTH} characters long."
        ))
    if password == current or password.lower() == username.lower() or len(set(password)) < 5:
        raise HTTPException(status_code=400, detail="Scegli una password diversa e meno prevedibile. / Choose a different, less predictable password.")


async def _verify_user_password(user: Dict[str, Any], password: str) -> bool:
    return await asyncio.to_thread(verify_password, password, user["salt"], user["password_hash"])


async def _confirm_own_password(request: Request, user: Dict[str, Any], password: str) -> None:
    """Password re-check inside a session, with the same limits as the login page."""
    ip = client_ip(request)
    allowed, retry_after = check_login_allowed(ip, user["username"])
    if not allowed:
        raise _too_many_attempts(retry_after)
    if not await _verify_user_password(user, password):
        record_login_failure(ip, user["username"])
        raise HTTPException(status_code=401, detail="Password attuale errata. / Wrong current password.")


@app.post("/api/auth/login")
async def auth_login(req: LoginRequest, request: Request):
    ip = client_ip(request)
    allowed, retry_after = check_login_allowed(ip, req.username)
    if not allowed:
        raise _too_many_attempts(retry_after)

    user = get_user_by_username(req.username)
    if user and not user["disabled"]:
        valid = await _verify_user_password(user, req.password)
    else:
        await asyncio.to_thread(burn_password_check, req.password)
        valid = False
    if not valid:
        record_login_failure(ip, req.username)
        add_audit_event("login_failed", req.username, ip, status=401)
        raise HTTPException(status_code=401, detail="Credenziali non valide. / Invalid credentials.")

    if user["must_change_password"] and req.password == "admin" and not is_local_request(request):
        # Everybody knows the factory password: from the network it opens nothing
        add_audit_event("login_default_password_refused", req.username, ip, status=403)
        raise HTTPException(status_code=403, detail=(
            "La password predefinita funziona solo dal server stesso. Aprire http://127.0.0.1:8000 sul server, oppure "
            "eseguire lì: python -m backend.manage set-password admin / The default password only works on the server "
            "itself. Open http://127.0.0.1:8000 there, or run: python -m backend.manage set-password admin"
        ))

    if password_needs_rehash(user["password_hash"]):
        upgrade_password_hash(user["username"], *await asyncio.to_thread(hash_password, req.password))

    if user["totp_enabled"]:
        # The failure counter is cleared only once the second factor is right too
        return {
            "requires_2fa": True,
            "temp_token": create_session_token(
                user["username"], user["role"], expires_in_seconds=600, is_temp=True, token_version=user["token_version"]
            ),
        }

    record_login_success(ip, user["username"])
    record_user_login(user["username"])
    add_audit_event("login", user["username"], ip, status=200)
    return {"requires_2fa": False, **_new_session(user["username"])}


@app.post("/api/auth/verify-2fa")
async def auth_verify_2fa(req: Verify2FARequest, request: Request):
    ip = client_ip(request)
    decoded = verify_session_token(req.temp_token, allow_temp=True)
    user = get_user_by_username(str(decoded.get("sub") or "")) if decoded and decoded.get("temp") else None
    if not user or user["disabled"] or int(decoded.get("tv") or 0) != user["token_version"]:
        raise HTTPException(status_code=401, detail="Token 2FA temporaneo non valido o scaduto. / Invalid or expired 2FA token.")
    username = user["username"]

    allowed, retry_after = check_totp_allowed(username)
    if not allowed:
        revoke_session_token(req.temp_token)
        raise _too_many_attempts(retry_after)

    step = match_totp_step(user["totp_secret"], req.code)
    # A code is valid once: seen over a shoulder or intercepted, it cannot be replayed
    if step is None or not consume_totp_step(username, step):
        record_totp_failure(username)
        add_audit_event("2fa_failed", username, ip, status=401)
        raise HTTPException(status_code=401, detail="Codice TOTP non valido o già usato. / Invalid or already used TOTP code.")

    clear_totp_failures(username)
    revoke_session_token(req.temp_token)
    record_login_success(ip, username)
    record_user_login(username)
    add_audit_event("login", username, ip, "2FA", 200)
    return _new_session(username)


@app.post("/api/auth/logout")
async def auth_logout(authorization: Optional[str] = Header(None)):
    if authorization and authorization.startswith("Bearer "):
        revoke_session_token(authorization[7:].strip())
    return {"success": True}


@app.get("/api/auth/me")
async def auth_me(request: Request):
    payload = _user_payload(request.state.user)
    return {**payload, "user": payload}


@app.post("/api/auth/2fa/setup")
async def auth_2fa_setup(request: Request):
    user = request.state.user
    if user["totp_enabled"]:
        raise HTTPException(status_code=409, detail="2FA già attiva: disattivarla prima di configurarla di nuovo. / 2FA is already enabled: disable it first.")
    secret = generate_totp_secret()
    otpauth_uri = get_otpauth_uri(user["username"], secret, issuer="UrielScan")
    set_user_pending_totp(user["username"], secret)
    return {"secret": secret, "otpauth_uri": otpauth_uri, "qr_svg": generate_qr_svg_data_uri(otpauth_uri)}


@app.post("/api/auth/2fa/enable")
async def auth_2fa_enable(req: Enable2FARequest, request: Request):
    user = request.state.user
    if user["totp_enabled"]:
        raise HTTPException(status_code=409, detail="2FA già attiva. / 2FA is already enabled.")
    secret = user["totp_pending_secret"]
    if not secret or not verify_totp_code(secret, req.code):
        raise HTTPException(status_code=400, detail="Codice OTP non valido. Verifica l'ora del dispositivo. / Invalid OTP code. Check the device clock.")

    enable_user_totp(user["username"], secret)
    add_audit_event("2fa_enabled", user["username"], client_ip(request), status=200)
    return {
        "success": True,
        "totp_enabled": True,
        "token": _new_session(user["username"])["token"],
        "message": "Autenticazione a due fattori (2FA TOTP) attivata con successo."
    }


@app.post("/api/auth/2fa/disable")
async def auth_2fa_disable(req: Disable2FARequest, request: Request):
    user = request.state.user
    username = user["username"]
    await _confirm_own_password(request, user, req.password)
    if user["totp_enabled"]:
        allowed, retry_after = check_totp_allowed(username)
        if not allowed:
            raise _too_many_attempts(retry_after)
        if not verify_totp_code(user["totp_secret"], req.code):
            record_totp_failure(username)
            raise HTTPException(status_code=401, detail="Codice TOTP non valido. / Invalid TOTP code.")

    disable_user_totp(username)
    add_audit_event("2fa_disabled", username, client_ip(request), status=200)
    return {
        "success": True,
        "totp_enabled": False,
        "message": "Autenticazione a due fattori disabilitata."
    }


@app.post("/api/auth/change-password")
async def auth_change_password(req: ChangePasswordRequest, request: Request):
    user = request.state.user
    await _confirm_own_password(request, user, req.current_password)
    _check_new_password(req.new_password, user["username"], req.current_password)

    update_user_password(user["username"], *await asyncio.to_thread(hash_password, req.new_password))
    add_audit_event("password_changed", user["username"], client_ip(request), status=200)
    return {"success": True, "message": "Password aggiornata con successo.", **_new_session(user["username"])}


# ==========================================
# USERS & AUDIT LOG (admin only, see backend/security.py)
# ==========================================

@app.get("/api/users")
async def list_users_endpoint():
    return list_users()


@app.post("/api/users", status_code=201)
async def create_user_endpoint(payload: UserCreateModel):
    if any(u["username"].lower() == payload.username.lower() for u in list_users()):
        raise HTTPException(status_code=409, detail="Nome utente già in uso. / Username already taken.")
    _check_new_password(payload.password, payload.username)
    uid = create_user(payload.username, *await asyncio.to_thread(hash_password, payload.password), payload.role)
    return next(u for u in list_users() if u["id"] == uid)


@app.patch("/api/users/{user_id}")
async def update_user_endpoint(user_id: str, payload: UserUpdateModel, request: Request):
    uid = _parse_int_id(user_id)
    user = get_user_by_id(uid)
    if not user:
        raise HTTPException(status_code=404, detail="Utente non trovato. / User not found.")
    loses_admin = (payload.role not in (None, "admin")) or payload.disabled
    if user["role"] == "admin" and loses_admin and count_active_admins(exclude_id=uid) == 0:
        raise HTTPException(status_code=409, detail="Deve restare almeno un amministratore attivo. / At least one active administrator is required.")
    if uid == request.state.user["id"] and (payload.password or payload.reset_2fa):
        raise HTTPException(status_code=400, detail="Per il proprio account usare il cambio password e la gestione 2FA. / Use your own password and 2FA settings.")

    if payload.password:
        _check_new_password(payload.password, user["username"])
        update_user_password(user["username"], *await asyncio.to_thread(hash_password, payload.password), must_change=True)
    if payload.reset_2fa:
        disable_user_totp(user["username"])
        clear_totp_failures(user["username"])
    if payload.role and payload.role != user["role"]:
        set_user_role(uid, payload.role)
    if payload.disabled is not None and payload.disabled != bool(user["disabled"]):
        set_user_disabled(uid, payload.disabled)
    return next(u for u in list_users() if u["id"] == uid)


@app.delete("/api/users/{user_id}")
async def delete_user_endpoint(user_id: str, request: Request):
    uid = _parse_int_id(user_id)
    user = get_user_by_id(uid)
    if not user:
        raise HTTPException(status_code=404, detail="Utente non trovato. / User not found.")
    if uid == request.state.user["id"]:
        raise HTTPException(status_code=409, detail="Non puoi eliminare il tuo account. / You cannot delete your own account.")
    delete_user(uid)
    return {"success": True}


@app.get("/api/audit-log")
async def audit_log_endpoint(limit: int = Query(200, ge=1, le=2000)):
    return get_audit_log(limit)


# ==========================================
# 2. SETTINGS & AI CONFIGURATION ENDPOINTS
# ==========================================

def _mask_settings(s: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(s)
    out["notify_webhook_configured"] = bool(out.pop("notify_webhook_url", ""))
    out.setdefault("notify_min_severity", "high")
    raw_key = str(out.get("ai_api_key") or "")
    out["ai_api_key"] = ""
    out["ai_api_key_configured"] = bool(raw_key)
    if len(raw_key) >= 8:
        out["ai_api_key_masked"] = f"...{raw_key[-4:]}"
    elif raw_key:
        out["ai_api_key_masked"] = "****"
    else:
        out["ai_api_key_masked"] = ""
    return {
        **out,
        "company_name": out.get("scanner_company_name", ""),
        "contact_email": out.get("scanner_company_email", ""),
        "website": out.get("scanner_company_website", ""),
        "logo_url": out.get("scanner_company_logo", ""),
    }


@app.get("/api/settings")
async def get_settings_endpoint():
    return _mask_settings(get_settings())


_KEYLESS_AI_PROVIDERS = ("ollama", "offline", "local", "")


def _require_key_for_new_destination(stored: Dict[str, Any], incoming: Dict[str, Any]) -> None:
    """The saved AI key belongs to the provider it was typed for: never hand it to another provider or address."""
    if not stored.get("ai_api_key"):
        return
    changed = any(
        field in incoming and str(incoming[field] or "").strip().rstrip("/") != str(stored.get(field) or "").strip().rstrip("/")
        for field in ("ai_provider", "ai_base_url")
    )
    if not changed:
        return
    if str(incoming.get("ai_provider") or stored.get("ai_provider") or "").lower() in _KEYLESS_AI_PROVIDERS:
        incoming["ai_api_key"] = ""
        return
    raise HTTPException(status_code=400, detail=(
        "Provider o indirizzo AI modificato: reinserire la chiave API. / AI provider or address changed: enter the API key again."
    ))


@app.put("/api/settings")
async def update_settings_endpoint(payload: SettingsModel):
    raw = {k: v for k, v in payload.model_dump().items() if v is not None}
    if "company_name" in raw and "scanner_company_name" not in raw:
        raw["scanner_company_name"] = raw.pop("company_name")
    if "contact_email" in raw and "scanner_company_email" not in raw:
        raw["scanner_company_email"] = raw.pop("contact_email")
    if "website" in raw and "scanner_company_website" not in raw:
        raw["scanner_company_website"] = raw.pop("website")
    if "logo_url" in raw and "scanner_company_logo" not in raw:
        raw["scanner_company_logo"] = raw.pop("logo_url")
    if "provider" in raw and "ai_provider" not in raw:
        raw["ai_provider"] = raw.pop("provider")
    if "api_key" in raw and "ai_api_key" not in raw:
        raw["ai_api_key"] = raw.pop("api_key")
    if "model" in raw and "ai_model" not in raw:
        raw["ai_model"] = raw.pop("model")
    if "base_url" in raw and "ai_base_url" not in raw:
        raw["ai_base_url"] = raw.pop("base_url")

    clear_key = bool(raw.pop("clear_ai_api_key", False))
    if clear_key:
        raw["ai_api_key"] = ""
    else:
        # Preserve stored AI key when UI submits blank or masked placeholder
        incoming_key = str(raw.get("ai_api_key", ""))
        if "ai_api_key" in raw and (incoming_key == "" or "..." in incoming_key or incoming_key == "****"):
            raw.pop("ai_api_key", None)
        if "ai_api_key" not in raw:
            _require_key_for_new_destination(get_settings(), raw)

    if raw.pop("clear_notify_webhook", False):
        raw["notify_webhook_url"] = ""
    elif not raw.get("notify_webhook_url"):
        raw.pop("notify_webhook_url", None)
    else:
        try:
            raw["notify_webhook_url"] = await asyncio.to_thread(validate_webhook_url, raw["notify_webhook_url"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    if raw.get("notify_min_severity", "high") not in NOTIFY_LEVELS:
        raise HTTPException(status_code=400, detail="Severità minima non valida. / Invalid minimum severity.")

    update_settings(raw)
    masked = _mask_settings(get_settings())
    return {
        "success": True,
        "settings": masked,
        **masked,
    }


@app.delete("/api/settings/ai-api-key")
async def delete_ai_api_key_endpoint():
    update_settings({"ai_api_key": ""})
    masked = _mask_settings(get_settings())
    return {
        "success": True,
        "settings": masked,
        **masked,
    }


@app.post("/api/settings/test-webhook")
async def test_webhook_endpoint(payload: WebhookTestModel):
    url = (payload.url or "").strip() or get_settings().get("notify_webhook_url", "")
    if not url:
        raise HTTPException(status_code=400, detail="Nessun webhook configurato. / No webhook configured.")
    text = "UrielScan: test notification / notifica di prova"
    host = urllib.parse.urlsplit(url).hostname or ""
    body: Dict[str, Any] = {"content": text} if host in ("discord.com", "discordapp.com") else {"event": "test", "text": text}
    if host == "hooks.slack.com":
        body = {"text": text}
    try:
        await asyncio.to_thread(send_webhook, url, body)
    except Exception as exc:
        return {"success": False, "message": str(exc)[:200] or type(exc).__name__}
    return {"success": True, "message": "OK"}


@app.post("/api/ai/test")
async def test_ai_endpoint(settings_override: Optional[SettingsModel] = None):
    current = get_settings()
    if settings_override:
        raw = {k: v for k, v in settings_override.model_dump().items() if v is not None}
        override = {
            field: raw.get(field, raw.get(alias))
            for field, alias in (("ai_provider", "provider"), ("ai_model", "model"), ("ai_base_url", "base_url"), ("ai_api_key", "api_key"))
            if raw.get(field, raw.get(alias)) is not None
        }
        new_key = str(override.get("ai_api_key") or "")
        if not new_key or "..." in new_key or new_key == "****":
            override.pop("ai_api_key", None)
            _require_key_for_new_destination(current, override)
        current.update(override)
    try:
        res = await test_ai_connection(current)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    return res


# ==========================================
# 3. ORGANIZATIONS (MSP / MULTI-TENANCY)
# ==========================================

@app.get("/api/organizations")
async def list_organizations():
    return get_organizations()


@app.post("/api/organizations", status_code=201)
async def add_organization(org: OrganizationCreateModel):
    data = org.model_dump()
    if data.get("logo_url") and not data.get("logo_data"):
        data["logo_data"] = data["logo_url"]
    if data.get("notes") and not data.get("description"):
        data["description"] = data["notes"]
    org_id = create_organization(data)
    new_org = get_organization_by_id(org_id)
    return new_org


@app.get("/api/organizations/{org_id}")
async def get_organization(org_id: str):
    return _require_organization(org_id)


@app.put("/api/organizations/{org_id}")
async def edit_organization(org_id: str, payload: OrganizationUpdateModel):
    oid = _parse_int_id(org_id)
    data = {k: v for k, v in payload.model_dump().items() if v is not None}
    if "logo_url" in data and "logo_data" not in data:
        data["logo_data"] = data.pop("logo_url")
    if "notes" in data and "description" not in data:
        data["description"] = data.pop("notes")
    updated = update_organization(oid, data)
    if not updated:
        raise HTTPException(status_code=404, detail="Organizzazione non trovata.")
    return get_organization_by_id(oid)


@app.delete("/api/organizations/{org_id}")
async def remove_organization(org_id: str):
    oid = _parse_int_id(org_id)
    await asyncio.to_thread(_delete_scan_artifacts, "org_id = ?", (oid,))
    deleted = delete_organization(oid)
    if not deleted:
        raise HTTPException(status_code=404, detail="Organizzazione non trovata.")
    reload_schedules()
    return {"success": True, "message": "Organizzazione eliminata con successo."}


# ==========================================
# 4. DASHBOARD STATS
# ==========================================

@app.get("/api/dashboard/stats")
async def dashboard_stats(org_id: Optional[str] = Query(None)):
    oid = _parse_optional_id(org_id)
    return get_dashboard_stats(oid)


# ==========================================
# 5. NMAP SCRIPTS CATALOG & PRESETS
# ==========================================

@app.get("/api/nmap/scripts")
async def nmap_scripts(
    category: Optional[str] = Query(None),
    search: Optional[str] = Query(None)
):
    return get_nse_catalog(category=category, search=search)


# ==========================================
# 6. SCANS MANAGEMENT & EXECUTION
# ==========================================

@app.get("/api/scans")
async def list_scans(
    org_id: Optional[str] = Query(None),
    ids: Optional[str] = Query(None, max_length=1000),
    light: bool = Query(False),
):
    if ids is not None:
        wanted = [_parse_int_id(i) for i in ids.split(",") if i.strip()][:50]
        scans = get_scans(ids=wanted) if wanted else []
    else:
        scans = get_scans(org_id=_parse_optional_id(org_id))
    out = [public_scan(s) for s in scans]
    if light:
        for s in out:
            for heavy in ("logs", "hosts", "ai_analysis"):
                s.pop(heavy, None)
    return out


# What agent/urielscan_probe.py can run
_PROBE_ENGINES = {"native", "native_net", "native_web", "nmap", "nuclei", "zap"}
_INTERNAL_SECRET_KEYS = ("password", "azure_client_secret")


def _check_targets(targets: str) -> None:
    valid, rejected = parse_targets(targets)
    if rejected or not valid:
        raise HTTPException(status_code=400, detail=(
            f"Target non validi / Invalid targets: {', '.join(rejected)[:300] or '-'}"
        ))


@app.post("/api/scans", status_code=201)
async def create_and_start_scan(payload: ScanCreateModel):
    oid = _require_organization(payload.org_id, status=400)["id"]
    _check_targets(payload.targets)

    cfg = dict(payload.config or {})
    if payload.nmap_args and "nmap_flags" not in cfg:
        cfg["nmap_flags"] = payload.nmap_args
    if payload.nse_scripts:
        cfg["nse_scripts"] = payload.nse_scripts
    if payload.nuclei_tags:
        cfg["nuclei_tags"] = payload.nuclei_tags
    if payload.nuclei_severity:
        cfg["nuclei_severities"] = payload.nuclei_severity
    if payload.web_checks is not None:
        cfg["web_checks"] = payload.web_checks
    if payload.zap_mode and "zap_mode" not in cfg:
        cfg["zap_mode"] = payload.zap_mode
    if payload.onion_mode is not None:
        cfg["onion_mode"] = bool(payload.onion_mode)
    raw_proxy = payload.proxy_url if payload.proxy_url is not None else cfg.get("proxy_url")
    if raw_proxy is not None and str(raw_proxy).strip():
        try:
            proxy_url = validate_proxy_url(str(raw_proxy))
            # Encrypted only when there is something to protect
            cfg["proxy_url"] = seal_value(proxy_url) if redact_url_credentials(proxy_url) != proxy_url else proxy_url
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    elif "proxy_url" in cfg:
        cfg.pop("proxy_url", None)

    if payload.enable_subdomain_enum is not None:
        cfg["enable_subdomain_enum"] = bool(payload.enable_subdomain_enum)
    if payload.subdomain_wordlist is not None:
        cfg["subdomain_wordlist"] = payload.subdomain_wordlist
    if payload.subdomain_checks is not None:
        cfg["subdomain_checks"] = payload.subdomain_checks
    if payload.cascade_subdomains is not None:
        cfg["cascade_subdomains"] = bool(payload.cascade_subdomains)
    if payload.cascade_limit is not None:
        cfg["cascade_limit"] = max(1, min(int(payload.cascade_limit), 50))

    if payload.enable_dir_enum is not None:
        cfg["enable_dir_enum"] = bool(payload.enable_dir_enum)
    if payload.dir_wordlist is not None:
        cfg["dir_wordlist"] = payload.dir_wordlist
    if payload.dir_extensions is not None:
        cfg["dir_extensions"] = payload.dir_extensions
    if payload.dir_recursion is not None:
        cfg["dir_recursion"] = bool(payload.dir_recursion)
    if payload.dir_max_depth is not None:
        cfg["dir_max_depth"] = max(1, min(int(payload.dir_max_depth), 10))
    if payload.dir_rate_limit is not None:
        cfg["dir_rate_limit"] = max(10, min(int(payload.dir_rate_limit), 500))
    if payload.dir_time_limit is not None:
        cfg["dir_time_limit"] = max(30, min(int(payload.dir_time_limit), 600))
    if payload.enable_tech_fingerprint is not None:
        cfg["enable_tech_fingerprint"] = bool(payload.enable_tech_fingerprint)
    if payload.enable_cve_intel is not None:
        cfg["enable_cve_intel"] = bool(payload.enable_cve_intel)
    if payload.enable_external_osint is not None:
        cfg["enable_external_osint"] = bool(payload.enable_external_osint)

    ephemeral_internal_secrets: Dict[str, str] = {}
    raw_iad = payload.internal_ad_config if isinstance(payload.internal_ad_config, dict) else cfg.pop("internal_ad_config", None)
    if isinstance(raw_iad, dict):
        sanitized_iad = dict(raw_iad)
        for secret_key in _INTERNAL_SECRET_KEYS:
            val = sanitized_iad.pop(secret_key, None)
            if isinstance(val, str) and val:
                ephemeral_internal_secrets[secret_key] = val
        cfg["internal_ad_config"] = sanitized_iad

    profile = payload.scan_type or payload.scan_profile or "standard"

    now_iso = datetime.now(timezone.utc).isoformat()

    aid: Optional[int] = None
    if payload.agent_id is not None and str(payload.agent_id).strip() != "":
        aid = _parse_int_id(payload.agent_id)
        agent = get_agent_by_id(aid)
        if not agent:
            raise HTTPException(status_code=400, detail="Agente remoto specificato non trovato.")
        unsupported = sorted(set(payload.engines or ["native"]) - _PROBE_ENGINES)
        if unsupported or cfg.get("onion_mode") or cfg.get("proxy_url"):
            raise HTTPException(status_code=400, detail=(
                "Non disponibile su una probe remota / Not available on a remote probe: "
                f"{', '.join(unsupported) or 'proxy / onion mode'}"
            ))

    is_remote = aid is not None
    initial_status = "queued" if is_remote else "running"
    initial_task = "Queued for remote probe..." if is_remote else "In coda di esecuzione..."

    conn = get_db_connection()
    with conn:
        cur = conn.execute("""
            INSERT INTO scans (org_id, name, targets, scan_profile, engines_json, config_json, status, progress, current_task, started_at, agent_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?);
        """, (
            oid,
            payload.name,
            payload.targets,
            profile,
            json.dumps(payload.engines or ["native"]),
            json.dumps(cfg),
            initial_status,
            initial_task,
            None if is_remote else now_iso,
            aid
        ))
        scan_id = cur.lastrowid
    conn.close()

    if not is_remote:
        # Launch local scan in background
        if ephemeral_internal_secrets:
            store_ephemeral_scan_secrets(scan_id, ephemeral_internal_secrets)
        start_scan_in_background(scan_id)

    return public_scan(get_scan_by_id(scan_id))


@app.get("/api/scans/{scan_id}")
async def get_scan_details(scan_id: str):
    sid = _parse_int_id(scan_id)
    scan = get_scan_by_id(sid)
    if not scan:
        raise HTTPException(status_code=404, detail="Scansione non trovata.")
    return public_scan(scan)


@app.get("/api/scans/{scan_id}/diff")
async def diff_scan(scan_id: str, base: Optional[str] = Query(None)):
    """What changed since an earlier scan (by default the previous one on the same targets)."""
    scan = get_scan_by_id(_parse_int_id(scan_id))
    if not scan:
        raise HTTPException(status_code=404, detail="Scansione non trovata.")
    base_id = _parse_optional_id(base) or find_previous_scan(scan)
    base_scan = get_scan_by_id(base_id) if base_id else None
    if base and not base_scan:
        raise HTTPException(status_code=404, detail="Scansione di confronto non trovata. / Base scan not found.")
    if not base_scan:
        return {"base_scan_id": None, "base_scan": None, "new": [], "resolved": [], "persisting": []}
    if base_scan["org_id"] != scan["org_id"] or base_id == scan["id"]:
        raise HTTPException(status_code=400, detail="Confrontare due scansioni diverse della stessa organizzazione. / Compare two different scans of the same organization.")
    return {
        "base_scan_id": base_id,
        "base_scan": {
            **{k: base_scan.get(k) for k in ("id", "name", "targets", "started_at", "completed_at", "status")},
            "incomplete": bool(base_scan["summary"].get("incomplete")),
        },
        **compare_scans(base_id, scan["id"]),
    }


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str):
    sid = _parse_int_id(scan_id)
    stop_scan(sid)
    await asyncio.to_thread(_delete_scan_artifacts, "id = ?", (sid,))
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM findings WHERE scan_id = ?;", (sid,))
        conn.execute("DELETE FROM reports WHERE scan_id = ?;", (sid,))
        cur = conn.execute("DELETE FROM scans WHERE id = ?;", (sid,))
        deleted = cur.rowcount > 0
    conn.close()
    if not deleted:
        raise HTTPException(status_code=404, detail="Scansione non trovata.")
    return {"success": True, "deleted_id": sid, "message": "Scansione eliminata con successo."}


@app.post("/api/scans/{scan_id}/stop")
async def stop_scan_endpoint(scan_id: str):
    sid = _parse_int_id(scan_id)
    stopped_local = stop_scan(sid)
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    with conn:
        cur = conn.execute("""
            UPDATE scans
            SET status = 'stopped', current_task = ?, completed_at = ?
            WHERE id = ? AND status IN ('running', 'queued');
        """, ("Scansione interrotta dall'utente.", now_iso, sid))
        stopped_sql = cur.rowcount > 0
    conn.close()
    stopped = stopped_local or stopped_sql
    return {"success": stopped, "message": "Scansione interrotta." if stopped else "La scansione non era in esecuzione o in coda."}


@app.get("/api/scans/{scan_id}/findings")
async def get_scan_findings(scan_id: str):
    sid = _parse_int_id(scan_id)
    return get_findings_for_scan(sid)


@app.get("/api/scans/{scan_id}/hosts")
async def get_scan_hosts(scan_id: str):
    sid = _parse_int_id(scan_id)
    scan = get_scan_by_id(sid)
    if not scan:
        return []
    return scan.get("hosts", [])


@app.get("/api/scans/{scan_id}/export")
async def export_scan_results(
    scan_id: str,
    format: str = Query("csv", pattern="^(csv|txt|pdf|json|sarif)$"),
    lang: str = Query("en", pattern="^(en|it)$"),
):
    orgs = get_organizations()
    org_map = {int(o["id"]): o for o in orgs}
    settings = get_settings()
    mssp_profile = {
        "company_name": settings.get("scanner_company_name", "UrielScan Security"),
        "analyst_name": settings.get("scanner_analyst_name", "Purple Team"),
        "contact_email": settings.get("scanner_company_email", ""),
        "logo_url": settings.get("scanner_company_logo", ""),
        "report_footer": settings.get("report_footer", ""),
    }

    is_it = (lang or "en").lower().startswith("it")
    if scan_id.strip().upper() == "ALL":
        scans_meta = get_scans()
        if not scans_meta:
            raise HTTPException(status_code=404, detail="Nessuna scansione disponibile per l'esportazione." if is_it else "No scans available for export.")
        all_findings: List[Dict[str, Any]] = []
        hosts_map: Dict[str, Any] = {}
        targets_list: List[str] = []
        for s in scans_meta:
            all_findings.extend(get_findings_for_scan(int(s["id"])))
            if s.get("targets"):
                targets_list.append(str(s["targets"]))
            for h in s.get("hosts", []):
                ip = h.get("ip")
                if ip:
                    hosts_map[ip] = h
        title = "UrielScan - Esportazione Aggregata MSP (Tutte le Scansioni)" if is_it else "UrielScan - MSP Aggregated Export (All Scans)"
        targets_str = ", ".join(dict.fromkeys(targets_list))
        hosts_list = list(hosts_map.values())
        client_org: Dict[str, Any] = {"name": "Vista Aggregata MSP" if is_it else "MSP Aggregated View"}
        safe_slug = "all_scans"
        findings = all_findings
    else:
        sid = _parse_int_id(scan_id)
        scan = get_scan_by_id(sid)
        if not scan:
            raise HTTPException(status_code=404, detail="Scansione non trovata." if is_it else "Scan not found.")
        scans_meta = [scan]
        findings = get_findings_for_scan(sid)
        hosts_list = scan.get("hosts", [])
        targets_str = scan.get("targets", "")
        title = f"UrielScan - {scan.get('name', f'Scan #{sid}')}"
        client_org = org_map.get(int(scan.get("org_id") or 0), {"name": "Organizzazione" if is_it else "Organization"})
        safe_slug = f"scan_{sid}"

    fmt = format.lower()
    if fmt == "csv":
        data = export_scan_results_csv(scans_meta, findings, org_map, lang=lang)
        media_type = "text/csv; charset=utf-8"
        filename = f"urielscan_{safe_slug}.csv"
    elif fmt == "txt":
        data = export_scan_results_txt(title, targets_str, hosts_list, findings, org_map, lang=lang)
        media_type = "text/plain; charset=utf-8"
        filename = f"urielscan_{safe_slug}.txt"
    elif fmt in ("json", "sarif"):
        exporter = export_scan_results_json if fmt == "json" else export_scan_results_sarif
        data = exporter([public_scan(s) for s in scans_meta], findings, org_map)
        media_type = "application/json" if fmt == "json" else "application/sarif+json"
        filename = f"urielscan_{safe_slug}.{'json' if fmt == 'json' else 'sarif'}"
    else:
        export_class = "ESPORTAZIONE RISULTATI SCANSIONE" if is_it else "SCAN RESULTS EXPORT"
        single_recon = (scans_meta[0].get("summary") or {}).get("recon") if len(scans_meta) == 1 else None
        single_cloud = (scans_meta[0].get("summary") or {}).get("cloud_posture") if len(scans_meta) == 1 else None
        single_internal = (scans_meta[0].get("summary") or {}).get("internal_ad") if len(scans_meta) == 1 else None
        data = await asyncio.to_thread(
            generate_pdf_document,
            report_title=title,
            classification=export_class,
            mssp_profile=mssp_profile,
            client_org=client_org,
            targets=targets_str,
            hosts=hosts_list,
            findings=findings,
            executive_notes="",
            ai_analysis=scans_meta[0].get("ai_analysis") if len(scans_meta) == 1 else None,
            include_ai=(len(scans_meta) == 1),
            include_evidence=True,
            include_host_topology=True,
            org_map=org_map if len(scans_meta) > 1 else None,
            engine_status=(scans_meta[0].get("summary") or {}).get("engine_status") if len(scans_meta) == 1 else None,
            lang=lang,
            recon_summary=single_recon,
            cloud_posture=single_cloud,
            internal_ad=single_internal,
        )
        media_type = "application/pdf"
        filename = f"urielscan_{safe_slug}.pdf"

    return Response(
        content=data,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/hosts")
async def get_all_hosts():
    scans = get_scans()
    hosts_map: Dict[str, Any] = {}
    for s in scans:
        for h in s.get("hosts", []):
            ip = h.get("ip")
            if ip:
                hosts_map[ip] = h
    return list(hosts_map.values())


@app.get("/api/findings")
async def list_all_findings(
    scan_id: Optional[str] = Query(None),
    org_id: Optional[str] = Query(None)
):
    if scan_id:
        return get_findings_for_scan(_parse_int_id(scan_id))
    sev_order = """
        CASE LOWER(severity)
            WHEN 'critical' THEN 1
            WHEN 'high' THEN 2
            WHEN 'medium' THEN 3
            WHEN 'low' THEN 4
            ELSE 5
        END ASC, cvss DESC, id ASC
    """
    conn = get_db_connection()
    oid = _parse_optional_id(org_id)
    if oid is not None:
        rows = conn.execute(f"SELECT * FROM findings WHERE org_id = ? ORDER BY {sev_order};", (oid,)).fetchall()
    else:
        rows = conn.execute(f"SELECT * FROM findings ORDER BY {sev_order};").fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ==========================================
# 7. FINDINGS REMEDIATION STATUS
# ==========================================

@app.patch("/api/findings/{finding_id}")
async def update_finding(finding_id: str, payload: FindingStatusUpdateModel):
    fid = _parse_int_id(finding_id)
    updated = update_finding_status(fid, payload.status)
    if not updated:
        raise HTTPException(status_code=404, detail="Finding non trovato.")
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM findings WHERE id = ?;", (fid,)).fetchone()
    conn.close()
    return dict(row) if row else {"success": True, "finding_id": fid, "status": payload.status}


# ==========================================
# 8. AI ANALYSIS ENDPOINTS
# ==========================================

@app.post("/api/ai/analyze")
async def ai_analyze_endpoint(req: AIAnalyzeRequest):
    if req.scan_id in (None, ""):
        raise HTTPException(status_code=400, detail="Selezionare una scansione. / Select a scan.")
    sid = _parse_int_id(req.scan_id)
    scan = get_scan_by_id(sid)
    if not scan:
        raise HTTPException(status_code=404, detail="Scansione non trovata. / Scan not found.")

    # False positives are not worth the analyst's time, nor the AI's
    all_findings = [f for f in get_findings_for_scan(sid) if f["status"] != "false_positive"]
    if req.finding_ids:
        fids = {_parse_int_id(fid) for fid in req.finding_ids}
        findings_to_analyze = [f for f in all_findings if f["id"] in fids]
        if not findings_to_analyze:
            raise HTTPException(status_code=404, detail="Nessuna delle vulnerabilità selezionate appartiene a questa scansione. / None of the selected findings belong to this scan.")
    else:
        findings_to_analyze = all_findings

    org = get_organization_by_id(scan["org_id"]) or {}
    settings = get_settings()

    lang = req.lang or "en"
    is_it = lang.lower().startswith("it")

    result = await analyze_findings(
        scan=scan,
        findings=findings_to_analyze,
        org=org,
        scanner_settings=settings,
        mode=req.mode or "purple_team",
        custom_prompt=req.extra_prompt or req.prompt or "",
        lang=lang,
        engine_status=(scan.get("summary") or {}).get("engine_status"),
    )

    # Provide frontend-compatible alias keys alongside backend keys
    step_prefix = "Fase" if is_it else "Step"
    result["red_team_paths"] = [
        f"{step_prefix} {ap.get('step', idx+1)} ({ap.get('title', 'Attack Step')}): {ap.get('details', '')}"
        if isinstance(ap, dict) else str(ap)
        for idx, ap in enumerate(result.get("attack_paths", []))
    ]
    result["blue_team_priorities"] = [
        f"[{rp.get('priority', 'P1')}] {rp.get('action', '')}"
        if isinstance(rp, dict) else str(rp)
        for rp in result.get("remediation_plan", [])
    ]
    detected_lbl = "Rilevato su asset" if is_it else "Detected on asset"
    perimeter_lbl = "Perimetro target" if is_it else "Target perimeter"
    result["mitre_techniques"] = [
        {
            "id": ((m.get("technique") or "T1190").split() or ["T1190"])[0],
            "name": m.get("technique") or "Exploit Public-Facing Application",
            "tactic": m.get("tactic") or "Initial Access",
            "description": f"{detected_lbl}: {', '.join(m.get('assets', ['Target']))}" if isinstance(m.get("assets"), list) else str(m.get("assets", perimeter_lbl))
        }
        if isinstance(m, dict) else {"id": "T1190", "name": str(m), "tactic": "Initial Access", "description": ""}
        for m in result.get("mitre_mapping", [])
    ]
    cmds = [rp.get("command") for rp in result.get("remediation_plan", []) if isinstance(rp, dict) and rp.get("command")]
    if cmds:
        result["remediation_script"] = "\n\n".join(cmds)

    # If full scan was analyzed, update DB record
    if not req.finding_ids:
        conn = get_db_connection()
        with conn:
            conn.execute("UPDATE scans SET ai_analysis_json = ? WHERE id = ?;", (json.dumps(result), sid))
        conn.close()

    # Persist AI report in ai_reports table for Report Management / "View all"
    ai_mode = req.mode or "purple_team"
    scope_type = "findings" if (req.finding_ids and len(req.finding_ids) > 0) else "global"
    md_sections = [
        f"# {ai_mode.upper()} — {scan.get('name', f'Scan #{sid}')}",
        f"**Targets:** {scan.get('targets', '')}",
        "",
        "## Executive Summary",
        str(result.get("executive_summary") or ""),
    ]
    if result.get("red_team_paths"):
        md_sections += ["", "## Red Team Attack Paths"] + [f"- {p}" for p in result["red_team_paths"]]
    if result.get("blue_team_priorities"):
        md_sections += ["", "## Blue Team Hardening Priorities"] + [f"- {p}" for p in result["blue_team_priorities"]]
    if result.get("remediation_script"):
        md_sections += ["", "## Remediation Playbook", "*AI-generated: review every command before running it.*", "```bash", str(result["remediation_script"]), "```"]

    ai_report_id = f"AIRPT-{secrets.token_hex(4).upper()}"
    ai_title = f"[{ai_mode.replace('_', ' ').upper()}] {scan.get('name', f'Scan #{sid}')}"
    saved_ai_report = create_ai_report(
        report_id=ai_report_id,
        org_id=int(scan.get("org_id") or org.get("id") or 1),
        mode=ai_mode,
        scope_type=scope_type,
        title=ai_title,
        model_used=str(result.get("model_used") or settings.get("ai_model") or "local"),
        locale=lang,
        prompt=req.extra_prompt or req.prompt or "",
        content_md="\n".join(md_sections).strip(),
        scan_id=sid,
    )
    result["saved_report"] = saved_ai_report

    return result


@app.get("/api/ai/reports")
async def list_ai_reports_endpoint(org_id: Optional[str] = Query(None)):
    oid = _parse_optional_id(org_id)
    return get_ai_reports(org_id=oid)


@app.delete("/api/ai/reports/{report_id}")
async def delete_ai_report_endpoint(report_id: str):
    deleted = delete_ai_report(report_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="AI report not found.")
    return {"success": True, "deleted_id": report_id}


# ==========================================
# 9. WHITE-LABEL REPORTING ENDPOINTS
# ==========================================

@app.get("/api/reports")
async def list_reports(org_id: Optional[str] = Query(None)):
    oid = _parse_optional_id(org_id)
    conn = get_db_connection()
    if oid is not None:
        rows = conn.execute("""
            SELECT r.*, o.name as org_name
            FROM reports r
            JOIN organizations o ON r.org_id = o.id
            WHERE r.org_id = ?
            ORDER BY r.created_at DESC;
        """, (oid,)).fetchall()
    else:
        rows = conn.execute("""
            SELECT r.*, o.name as org_name
            FROM reports r
            JOIN organizations o ON r.org_id = o.id
            ORDER BY r.created_at DESC;
        """).fetchall()
    conn.close()

    res = []
    for r in rows:
        item = dict(r)
        item["summary"] = json.loads(item.get("summary_json") or "{}")
        res.append(item)
    return res


@app.post("/api/reports/generate", status_code=201)
async def generate_report_endpoint(req: ReportGenerateRequest):
    try:
        lang = req.lang or "en"
        is_it = lang.lower().startswith("it")
        default_class = "CONFIDENZIALE - PURPLE TEAM ASSESSMENT" if is_it else "CONFIDENTIAL - PURPLE TEAM ASSESSMENT"
        classification = req.classification if req.classification and req.classification not in ("CONFIDENZIALE - PURPLE TEAM ASSESSMENT", "CONFIDENTIAL - PURPLE TEAM ASSESSMENT") else default_class
        report_data = await asyncio.to_thread(
            generate_html_report,
            scan_id=_parse_int_id(req.scan_id),
            classification=classification,
            custom_title=req.title,
            lang=lang
        )
        return report_data
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))


@app.post("/api/reports/export")
async def export_custom_report_endpoint(req: ReportExportRequest):
    sid = _parse_int_id(req.scan_id)
    scan = get_scan_by_id(sid)
    if not scan:
        raise HTTPException(status_code=404, detail="Scansione non trovata.")

    lang = req.lang or "en"
    is_it = lang.lower().startswith("it")

    orgs = get_organizations()
    org_map = {int(o["id"]): o for o in orgs}
    default_org_name = "Organizzazione Cliente" if is_it else "Client Organization"
    client_org = org_map.get(int(scan.get("org_id") or 0), {"name": default_org_name})
    settings = get_settings()
    mssp_profile = {
        "company_name": settings.get("scanner_company_name", "UrielScan Security"),
        "analyst_name": settings.get("scanner_analyst_name", "Purple Team"),
        "contact_email": settings.get("scanner_company_email", ""),
        "logo_url": settings.get("scanner_company_logo", ""),
        "report_footer": settings.get("report_footer", ""),
    }

    findings = get_findings_for_scan(sid)
    hosts = scan.get("hosts", [])
    targets = scan.get("targets", "")
    client_name_short = client_org.get('name', 'Cliente' if is_it else 'Client')
    title = req.report_title or f"Security Assessment - {client_name_short} ({scan.get('name', f'Scan #{sid}')})"
    
    default_class = "CONFIDENZIALE - PURPLE TEAM ASSESSMENT" if is_it else "CONFIDENTIAL - PURPLE TEAM ASSESSMENT"
    classification = req.classification if req.classification and req.classification not in ("CONFIDENZIALE - PURPLE TEAM ASSESSMENT", "CONFIDENTIAL - PURPLE TEAM ASSESSMENT") else default_class
    ai_analysis = scan.get("ai_analysis") if req.include_ai else None

    fmt = req.format.lower()
    saved_report_id = ""
    scan_recon_summary = (scan.get("summary") or {}).get("recon")
    scan_cloud_posture = (scan.get("summary") or {}).get("cloud_posture")
    scan_internal_ad = (scan.get("summary") or {}).get("internal_ad")
    if fmt == "pdf":
        data = await asyncio.to_thread(
            generate_pdf_document,
            report_title=title,
            classification=classification,
            mssp_profile=mssp_profile,
            client_org=client_org,
            targets=targets,
            hosts=hosts,
            findings=findings,
            executive_notes=req.executive_notes or "",
            ai_analysis=ai_analysis,
            include_ai=req.include_ai,
            include_evidence=req.include_evidence,
            include_host_topology=req.include_host_topology,
            lang=lang,
            recon_summary=scan_recon_summary,
            cloud_posture=scan_cloud_posture,
            internal_ad=scan_internal_ad,
            engine_status=(scan.get("summary") or {}).get("engine_status"),
        )
        media_type = "application/pdf"
        filename = f"urielscan_report_scan_{sid}.pdf"
    elif fmt == "docx":
        data = await asyncio.to_thread(
            generate_docx_report,
            report_title=title,
            classification=classification,
            mssp_profile=mssp_profile,
            client_org=client_org,
            targets=targets,
            hosts=hosts,
            findings=findings,
            executive_notes=req.executive_notes or "",
            ai_analysis=ai_analysis,
            include_ai=req.include_ai,
            include_evidence=req.include_evidence,
            include_host_topology=req.include_host_topology,
            lang=lang,
            recon_summary=scan_recon_summary,
            cloud_posture=scan_cloud_posture,
            internal_ad=scan_internal_ad,
            engine_status=(scan.get("summary") or {}).get("engine_status"),
        )
        media_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        filename = f"urielscan_report_scan_{sid}.docx"
    else:
        report_data = await asyncio.to_thread(
            generate_html_report,
            scan_id=sid,
            classification=classification,
            custom_title=title,
            lang=lang,
            executive_notes=req.executive_notes or "",
            include_ai=req.include_ai,
            include_evidence=req.include_evidence,
            include_host_topology=req.include_host_topology,
        )
        saved_report_id = report_data.get("id", "")
        file_path = report_data.get("file_path", "")
        if not file_path or not os.path.isfile(file_path):
            raise HTTPException(status_code=500, detail="Errore nella generazione del report HTML." if is_it else "Error generating HTML report.")
        with open(file_path, "rb") as f:
            data = f.read()
        media_type = "text/html; charset=utf-8"
        filename = f"urielscan_report_scan_{sid}.html"

    # Persist exported PDF / DOCX reports into DB & reports/ folder so Report History tracks all exports
    if fmt in ("pdf", "docx"):
        DB_REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        saved_report_id = f"RPT-{sid}-{secrets.token_hex(3).upper()}"
        out_path = DB_REPORTS_DIR / f"{saved_report_id}.{fmt}"
        out_path.write_bytes(data)
        summary_meta = {
            "format": fmt,
            "risk_score": (scan.get("summary") or {}).get("risk_score", 0),
            "total_findings": len(findings),
            "include_ai": bool(req.include_ai),
        }
        now_iso = datetime.now(timezone.utc).isoformat()
        conn = get_db_connection()
        with conn:
            conn.execute("""
                INSERT INTO reports (id, scan_id, org_id, title, classification, created_at, file_path, summary_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                saved_report_id,
                sid,
                int(scan.get("org_id") or 1),
                title,
                classification,
                now_iso,
                str(out_path),
                json.dumps(summary_meta),
            ))
        conn.close()

    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Access-Control-Expose-Headers": "X-Report-Id",
    }
    if saved_report_id:
        headers["X-Report-Id"] = saved_report_id

    return Response(
        content=data,
        media_type=media_type,
        headers=headers,
    )


def _resolve_report_media(file_path: str, report_id: str):
    ext = Path(file_path).suffix.lower()
    if ext == ".pdf":
        return "application/pdf", f"{report_id}.pdf"
    if ext == ".docx":
        return "application/vnd.openxmlformats-officedocument.wordprocessingml.document", f"{report_id}.docx"
    return "text/html", f"{report_id}.html"


@app.get("/api/reports/{report_id}/view")
async def view_report(report_id: str):
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM reports WHERE id = ?;", (report_id,)).fetchone()
    conn.close()
    if not row or not os.path.isfile(row["file_path"]):
        raise HTTPException(status_code=404, detail="File di report non trovato.")

    media_type, filename = _resolve_report_media(row["file_path"], report_id)
    if filename.endswith(".docx"):
        return FileResponse(row["file_path"], media_type=media_type, filename=filename)
    return FileResponse(row["file_path"], media_type=media_type)


@app.get("/api/reports/{report_id}/download")
async def download_report(report_id: str):
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM reports WHERE id = ?;", (report_id,)).fetchone()
    conn.close()
    if not row or not os.path.isfile(row["file_path"]):
        raise HTTPException(status_code=404, detail="File di report non trovato.")

    media_type, filename = _resolve_report_media(row["file_path"], report_id)
    return FileResponse(row["file_path"], media_type=media_type, filename=filename)


@app.delete("/api/reports/{report_id}")
async def delete_report(report_id: str):
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM reports WHERE id = ?;", (report_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Report non trovato.")

    file_path = row["file_path"]
    if os.path.isfile(file_path):
        try:
            os.remove(file_path)
        except Exception:
            pass

    with conn:
        conn.execute("DELETE FROM reports WHERE id = ?;", (report_id,))
    conn.close()

    return {"success": True, "message": "Report eliminato con successo."}


# ==========================================
# 10. SCAN SCHEDULER ENDPOINTS
# ==========================================

@app.get("/api/schedules")
async def list_schedules(org_id: Optional[str] = Query(None)):
    conn = get_db_connection()
    oid = _parse_optional_id(org_id)
    if oid is not None:
        rows = conn.execute("""
            SELECT s.*, o.name as org_name
            FROM schedules s
            JOIN organizations o ON s.org_id = o.id
            WHERE s.org_id = ?
            ORDER BY s.id DESC;
        """, (oid,)).fetchall()
    else:
        rows = conn.execute("""
            SELECT s.*, o.name as org_name
            FROM schedules s
            JOIN organizations o ON s.org_id = o.id
            ORDER BY s.id DESC;
        """).fetchall()
    conn.close()

    return [_schedule_payload(r) for r in rows]


def _check_schedule_trigger(sched: Dict[str, Any]) -> None:
    try:
        build_trigger(sched)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def _clean_schedule_config(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Schedules are stored: refuse options that would need a stored secret, and encrypt proxy credentials."""
    cfg = dict(config or {})
    iad = cfg.get("internal_ad_config")
    if isinstance(iad, dict):
        cfg["internal_ad_config"] = {k: v for k, v in iad.items() if k not in _INTERNAL_SECRET_KEYS}
    if cfg.get("proxy_url"):
        try:
            cfg["proxy_url"] = seal_value(validate_proxy_url(str(cfg["proxy_url"])) or "")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    if cfg.get("agent_id"):
        cfg["agent_id"] = _parse_int_id(cfg["agent_id"])
        if not get_agent_by_id(cfg["agent_id"]):
            raise HTTPException(status_code=400, detail="Agente remoto specificato non trovato.")
    return cfg


def _schedule_payload(row: Any) -> Dict[str, Any]:
    item = dict(row)
    cfg = json.loads(item.pop("scan_config_json", None) or "{}")
    item["scan_config"] = public_scan({"config": cfg})["config"]
    item["enabled"] = bool(item["enabled"])
    return item


@app.post("/api/schedules", status_code=201)
async def create_schedule_endpoint(payload: ScheduleCreateModel):
    oid = _require_organization(payload.org_id, status=400)["id"]
    _check_targets(payload.targets)
    cfg = _clean_schedule_config(payload.scan_config)
    if payload.profile and "profile" not in cfg:
        cfg["profile"] = payload.profile
    _check_schedule_trigger(payload.model_dump())

    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    with conn:
        cur = conn.execute("""
            INSERT INTO schedules (
                org_id, name, targets, frequency, cron_expr, time_of_day, day_of_week, day_of_month,
                scan_config_json, enabled, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """, (
            oid,
            payload.name,
            payload.targets,
            payload.frequency or "weekly",
            payload.cron_expr,
            payload.time_of_day or "02:00",
            str(payload.day_of_week) if payload.day_of_week is not None else "MON",
            payload.day_of_month or 1,
            json.dumps(cfg),
            1 if payload.enabled else 0,
            now_iso
        ))
        sched_id = cur.lastrowid
    conn.close()

    reload_schedules()
    return {"success": True, "schedule_id": sched_id, **_read_schedule(sched_id)}


def _read_schedule(schedule_id: int) -> Dict[str, Any]:
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM schedules WHERE id = ?;", (schedule_id,)).fetchone()
    conn.close()
    return _schedule_payload(row)


@app.put("/api/schedules/{schedule_id}")
async def update_schedule_endpoint(schedule_id: str, payload: ScheduleUpdateModel):
    sid = _parse_int_id(schedule_id)
    conn = get_db_connection()
    sched = conn.execute("SELECT * FROM schedules WHERE id = ?;", (sid,)).fetchone()
    if not sched:
        conn.close()
        raise HTTPException(status_code=404, detail="Schedulazione non trovata.")

    merged = {**dict(sched), **{k: v for k, v in payload.model_dump().items() if v is not None}}
    if payload.enabled is not False:
        _check_schedule_trigger(merged)
    if payload.targets is not None:
        _check_targets(payload.targets)

    updates = []
    params = []

    if payload.name is not None:
        updates.append("name = ?")
        params.append(payload.name)
    if payload.targets is not None:
        updates.append("targets = ?")
        params.append(payload.targets)
    if payload.frequency is not None:
        updates.append("frequency = ?")
        params.append(payload.frequency)
    if payload.cron_expr is not None:
        updates.append("cron_expr = ?")
        params.append(payload.cron_expr)
    if payload.time_of_day is not None:
        updates.append("time_of_day = ?")
        params.append(payload.time_of_day)
    if payload.day_of_week is not None:
        updates.append("day_of_week = ?")
        params.append(str(payload.day_of_week))
    if payload.day_of_month is not None:
        updates.append("day_of_month = ?")
        params.append(payload.day_of_month)
    if payload.scan_config is not None or payload.profile is not None:
        stored_cfg = json.loads(sched["scan_config_json"] or "{}")
        cfg = dict(stored_cfg)
        if payload.scan_config is not None:
            incoming_cfg = dict(payload.scan_config)
            # The UI only ever sees the proxy with its credentials hidden: sent back unchanged, keep the stored one
            keep_proxy = "://***@" in str(incoming_cfg.get("proxy_url") or "")
            if keep_proxy:
                incoming_cfg.pop("proxy_url")
            cfg = _clean_schedule_config(incoming_cfg)
            if keep_proxy and stored_cfg.get("proxy_url"):
                cfg["proxy_url"] = stored_cfg["proxy_url"]
        if payload.profile is not None:
            cfg["profile"] = payload.profile
        updates.append("scan_config_json = ?")
        params.append(json.dumps(cfg))
    if payload.enabled is not None:
        updates.append("enabled = ?")
        params.append(1 if payload.enabled else 0)

    if updates:
        params.append(sid)
        with conn:
            conn.execute(f"UPDATE schedules SET {', '.join(updates)} WHERE id = ?;", params)
    conn.close()

    reload_schedules()
    return {"success": True, "schedule_id": sid, **_read_schedule(sid)}


@app.delete("/api/schedules/{schedule_id}")
async def delete_schedule_endpoint(schedule_id: str):
    sid = _parse_int_id(schedule_id)
    conn = get_db_connection()
    with conn:
        cur = conn.execute("DELETE FROM schedules WHERE id = ?;", (sid,))
        deleted = cur.rowcount > 0
    conn.close()
    if not deleted:
        raise HTTPException(status_code=404, detail="Schedulazione non trovata.")

    reload_schedules()
    return {"success": True, "message": "Schedulazione eliminata con successo."}


@app.post("/api/schedules/{schedule_id}/run-now")
@app.post("/api/schedules/{schedule_id}/run")
async def schedule_run_now_endpoint(schedule_id: str):
    sid = _parse_int_id(schedule_id)
    try:
        new_scan_id = await trigger_schedule_now(sid)
        return {"success": True, "scan_id": new_scan_id, "message": "Scansione avviata immediatamente."}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ==========================================
# 11. REMOTE PROBE AGENT ENDPOINTS (ADMIN & PROBE)
# ==========================================

def _require_agent(x_agent_token: Optional[str] = Header(None)) -> Dict[str, Any]:
    if not x_agent_token:
        raise HTTPException(status_code=401, detail="Header X-Agent-Token mancante.")
    agent = get_agent_by_token(x_agent_token)
    if not agent:
        raise HTTPException(status_code=401, detail="Token agente non valido o inesistente.")
    return agent


@app.get("/api/network/nat-check")
async def network_nat_check(targets: str = Query("")):
    targets_list = [t.strip() for t in targets.split(",") if t.strip()]
    return await asyncio.to_thread(check_targets_nat_loopback, targets_list)


@app.get("/api/agents")
async def list_agents(org_id: Optional[str] = Query(None)):
    oid = _parse_optional_id(org_id)
    return get_agents(org_id=oid)


@app.post("/api/agents", status_code=201)
async def create_agent_endpoint(payload: AgentCreateModel):
    oid = _parse_int_id(payload.org_id)
    org = get_organization_by_id(oid)
    if not org:
        raise HTTPException(status_code=400, detail="Organizzazione specificata non valida.")
    agent = create_agent(oid, payload.name.strip())
    return agent


_INSTALLER_TICKET_TTL_SEC = 86400
_INSTALLER_TICKETS: Dict[str, Dict[str, Any]] = {}


def _prune_installer_tickets() -> None:
    now = time.time()
    expired = [k for k, v in _INSTALLER_TICKETS.items() if v.get("expires_at", 0) <= now]
    for k in expired:
        _INSTALLER_TICKETS.pop(k, None)


_SERVER_URL_RE = re.compile(r"https?://(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/-]*)?")


def _resolve_server_url_from_request(explicit_url: Optional[str], request: Request) -> str:
    server_url = (explicit_url or "").strip().rstrip("/")
    if not server_url:
        proto = request.headers.get("x-forwarded-proto") or request.url.scheme
        host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
        server_url = f"{proto}://{host}".rstrip("/")
    # It ends up inside shell and PowerShell commands
    if not _SERVER_URL_RE.fullmatch(server_url):
        raise HTTPException(status_code=400, detail="URL del server non valido (http/https). / Invalid server URL (http/https).")
    return server_url


def _installer_token(agent_id: int, payload: ProbeInstallerRequest) -> str:
    """Key to embed: the one the UI already holds or, on explicit request, a new one that disconnects the installed probe."""
    token = (payload.token or "").strip()
    if token:
        owner = get_agent_by_token(token)
        if not owner or owner["id"] != agent_id:
            raise HTTPException(status_code=400, detail="La chiave non appartiene a questa probe. / The key does not belong to this probe.")
        return token
    if not payload.rotate:
        raise HTTPException(status_code=409, detail=(
            "Serve una nuova chiave: la probe già installata verrà scollegata e andrà reinstallata. / "
            "A new key is needed: the probe already installed will be disconnected and must be reinstalled."
        ))
    rotated = rotate_agent_token(agent_id)
    if not rotated or not rotated.get("token"):
        raise HTTPException(status_code=500, detail="Impossibile generare nuova chiave agente.")
    # Links made with the previous key would install a probe that cannot connect
    for k in [tk for tk, tv in _INSTALLER_TICKETS.items() if tv.get("agent_id") == agent_id]:
        _INSTALLER_TICKETS.pop(k, None)
    return rotated["token"]


@app.post("/api/agents/{agent_id}/installer")
async def generate_agent_installer_endpoint(agent_id: str, payload: ProbeInstallerRequest, request: Request):
    aid = _parse_int_id(agent_id)
    agent = get_agent_by_id(aid)
    if not agent:
        raise HTTPException(status_code=404, detail="Agente non trovato.")

    server_url = _resolve_server_url_from_request(payload.server_url, request)
    token = _installer_token(aid, payload)
    safe_slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", agent.get("name", f"probe-{aid}")).strip("-").lower() or f"probe-{aid}"

    try:
        if payload.platform == "windows_msi":
            content = await asyncio.to_thread(
                build_windows_msi,
                agent["name"],
                token,
                server_url,
                bool(payload.insecure),
                int(payload.interval),
            )
            return Response(
                content=content,
                media_type="application/octet-stream",
                headers={
                    "Content-Disposition": f'attachment; filename="urielscan-probe-{safe_slug}.msi"',
                    "Access-Control-Expose-Headers": "Content-Disposition",
                },
            )
        else:
            content = await asyncio.to_thread(
                build_linux_sh,
                agent["name"],
                token,
                server_url,
                bool(payload.insecure),
                int(payload.interval),
            )
            return Response(
                content=content,
                media_type="text/x-shellscript",
                headers={
                    "Content-Disposition": f'attachment; filename="urielscan-probe-{safe_slug}.sh"',
                    "Access-Control-Expose-Headers": "Content-Disposition",
                },
            )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.post("/api/agents/{agent_id}/installer-link")
async def create_agent_installer_link(agent_id: str, payload: ProbeInstallerRequest, request: Request):
    aid = _parse_int_id(agent_id)
    agent = get_agent_by_id(aid)
    if not agent:
        raise HTTPException(status_code=404, detail="Agente non trovato.")

    server_url = _resolve_server_url_from_request(payload.server_url, request)
    token = _installer_token(aid, payload)
    safe_slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", agent.get("name", f"probe-{aid}")).strip("-").lower() or f"probe-{aid}"
    ext = "msi" if payload.platform == "windows_msi" else "sh"
    filename = f"urielscan-probe-{safe_slug}.{ext}"

    _prune_installer_tickets()
    ticket = secrets.token_urlsafe(32)
    ticket_hash = hashlib.sha256(ticket.encode("utf-8")).hexdigest()
    _INSTALLER_TICKETS[ticket_hash] = {
        "agent_id": aid,
        "agent_name": agent["name"],
        "platform": payload.platform,
        "server_url": server_url,
        "token": token,
        "insecure": bool(payload.insecure),
        "interval": int(payload.interval),
        "filename": filename,
        "expires_at": time.time() + _INSTALLER_TICKET_TTL_SEC,
    }

    local_download_path = f"/api/agent/installer/{ticket}"
    download_url = f"{server_url}{local_download_path}"

    if payload.platform == "windows_msi":
        insecure_ps = "[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}; " if payload.insecure else ""
        silent_command = (
            f'[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; '
            f'{insecure_ps}$msi = "$env:TEMP\\{filename}"; '
            f'Invoke-WebRequest -Uri "{download_url}" -OutFile $msi -UseBasicParsing; '
            # Same product already there: Windows Installer would keep the old key, so remove it first
            f"Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | "
            f"Where-Object {{ $_.DisplayName -eq 'UrielScan Remote Probe' }} | "
            f'ForEach-Object {{ Start-Process msiexec.exe -ArgumentList "/x $($_.PSChildName) /qn /norestart" -Wait -WindowStyle Hidden }}; '
            f'Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart" -Wait -WindowStyle Hidden'
        )
    else:
        curl_flags = "-fsSLk" if payload.insecure else "-fsSL"
        silent_command = (
            f'f=$(mktemp) && curl {curl_flags} "{download_url}" -o "$f" && sudo bash "$f"; rm -f "$f"'
        )

    return {
        "agent_id": aid,
        "agent_name": agent["name"],
        "platform": payload.platform,
        "filename": filename,
        "download_url": download_url,
        "local_download_path": local_download_path,
        "silent_command": silent_command,
        "token": token,
        "expires_in_seconds": _INSTALLER_TICKET_TTL_SEC,
    }


@app.get("/api/agent/installer/{ticket}")
async def download_agent_installer_by_ticket(ticket: str):
    _prune_installer_tickets()
    ticket_hash = hashlib.sha256((ticket or "").encode("utf-8")).hexdigest()
    entry = _INSTALLER_TICKETS.get(ticket_hash)
    if not entry:
        raise HTTPException(status_code=404, detail="Installer link expired or invalid.")

    agent = get_agent_by_id(entry["agent_id"])
    if not agent:
        _INSTALLER_TICKETS.pop(ticket_hash, None)
        raise HTTPException(status_code=404, detail="Probe agent has been revoked.")

    try:
        if entry["platform"] == "windows_msi":
            content = await asyncio.to_thread(
                build_windows_msi,
                entry["agent_name"],
                entry["token"],
                entry["server_url"],
                bool(entry["insecure"]),
                int(entry["interval"]),
            )
            media_type = "application/octet-stream"
        else:
            content = await asyncio.to_thread(
                build_linux_sh,
                entry["agent_name"],
                entry["token"],
                entry["server_url"],
                bool(entry["insecure"]),
                int(entry["interval"]),
            )
            media_type = "text/x-shellscript"
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{entry["filename"]}"',
            "Cache-Control": "no-store",
        },
    )


@app.delete("/api/agents/{agent_id}")
async def delete_agent_endpoint(agent_id: str):
    aid = _parse_int_id(agent_id)
    deleted = delete_agent(aid)
    if not deleted:
        raise HTTPException(status_code=404, detail="Agente non trovato.")
    for k in [tk for tk, tv in _INSTALLER_TICKETS.items() if tv.get("agent_id") == aid]:
        _INSTALLER_TICKETS.pop(k, None)
    return {"success": True, "message": "Agente eliminato con successo."}


@app.get("/api/agents/probe-script")
async def download_probe_script():
    script_path = BASE_DIR / "agent" / "urielscan_probe.py"
    if not script_path.exists():
        raise HTTPException(status_code=404, detail="Probe script non trovato.")
    return FileResponse(
        path=str(script_path),
        filename="urielscan_probe.py",
        media_type="text/x-python"
    )


@app.post("/api/agent/heartbeat")
async def probe_heartbeat(
    payload: Optional[ProbeHeartbeatModel] = Body(None),
    x_agent_token: Optional[str] = Header(None)
):
    agent = _require_agent(x_agent_token)
    p = payload or ProbeHeartbeatModel()
    update_agent_heartbeat(
        agent_id=agent["id"],
        hostname=p.hostname or "",
        ip_address=p.ip_address or "",
        os_info=p.os_info or "",
        engines=p.engines or {},
        version=p.version or "1.0.0"
    )
    return {"ok": True, "agent_id": agent["id"]}


@app.get("/api/agent/jobs/next")
async def probe_get_next_job(
    x_agent_token: Optional[str] = Header(None)
):
    agent = _require_agent(x_agent_token)
    conn = get_db_connection()
    job_id: Optional[int] = None
    while job_id is None:
        row = conn.execute(
            "SELECT id FROM scans WHERE agent_id = ? AND status = 'queued' ORDER BY id ASC LIMIT 1;", (agent["id"],)
        ).fetchone()
        if not row:
            conn.close()
            return {"job": None}
        with conn:
            claimed = conn.execute(
                """
                UPDATE scans SET status = 'running', started_at = ?, current_task = 'Picked up by remote probe...'
                WHERE id = ? AND status = 'queued';
                """,
                (datetime.now(timezone.utc).isoformat(), row["id"]),
            ).rowcount
        # Two polls at once: only one gets the job
        job_id = row["id"] if claimed else None
    conn.close()

    scan = get_scan_by_id(job_id)
    # The probe sits on somebody else's network: give it what it needs to run and nothing more
    job = {k: scan.get(k) for k in ("id", "org_id", "name", "targets", "scan_profile", "status", "engines")}
    job["config"] = {k: v for k, v in scan["config"].items() if k not in ("internal_ad_config", "proxy_url", "agent_id")}
    return {"job": job}


_MAX_LOG_LINES = 2000


def _json_list(value: Any, fallback: Any = None) -> Optional[List[Dict[str, Any]]]:
    """Probes send lists either as JSON or as a JSON string."""
    if isinstance(value, str) and value:
        try:
            value = json.loads(value)
        except ValueError:
            value = None
    if not isinstance(value, list):
        value = fallback
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else None


def _merge_logs(existing: List[Dict[str, Any]], incoming: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Probes up to 1.0 resend the whole log every time: append only what is new."""
    if not incoming:
        return existing
    if existing and incoming[: len(existing)] == existing:
        merged = incoming
    else:
        merged = existing + incoming
    return merged[-_MAX_LOG_LINES:]


@app.post("/api/agent/jobs/{scan_id}/progress")
async def probe_update_progress(
    scan_id: str,
    payload: ProbeProgressModel,
    x_agent_token: Optional[str] = Header(None)
):
    agent = _require_agent(x_agent_token)
    sid = _parse_int_id(scan_id)
    conn = get_db_connection()
    row = conn.execute("SELECT id, status, logs_json FROM scans WHERE id = ? AND agent_id = ?;", (sid, agent["id"])).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Job non trovato per questo agente.")

    # Anything but "running" (stopped, failed by the watchdog, already completed) tells the probe to give up
    is_stopped = row["status"] != "running"
    if not is_stopped:
        logs = _merge_logs(json.loads(row["logs_json"] or "[]"), _json_list(payload.logs_json, payload.logs))
        with conn:
            conn.execute(
                "UPDATE scans SET progress = ?, current_task = ?, logs_json = ? WHERE id = ? AND status = 'running';",
                (payload.progress, (payload.current_task or "")[:300], json.dumps(logs), sid),
            )
            conn.execute("UPDATE agents SET last_seen = ? WHERE id = ?;", (datetime.now(timezone.utc).isoformat(), agent["id"]))
    conn.close()
    return {"ok": True, "stop": is_stopped}


@app.post("/api/agent/jobs/{scan_id}/results")
async def probe_upload_results(
    scan_id: str,
    payload: ProbeResultsModel,
    x_agent_token: Optional[str] = Header(None)
):
    agent = _require_agent(x_agent_token)
    sid = _parse_int_id(scan_id)
    conn = get_db_connection()
    row = conn.execute("SELECT id, org_id, status, logs_json FROM scans WHERE id = ? AND agent_id = ?;", (sid, agent["id"])).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Job non trovato per questo agente.")

    if row["status"] in ("completed", "failed"):
        conn.close()
        raise HTTPException(status_code=409, detail="Risultati già ricevuti per questo job. / Results already received for this job.")

    hosts_data = (_json_list(payload.hosts_json, payload.hosts) or [])[:5000]
    logs = _merge_logs(json.loads(row["logs_json"] or "[]"), _json_list(payload.logs_json, payload.logs))
    findings = consolidate_findings([f for f in (payload.findings or []) if isinstance(f, dict)][:20_000])
    counts = severity_counts(findings)
    engine_status = {
        str(name)[:40]: {
            "status": st.get("status") if st.get("status") in ("ok", "partial", "failed", "skipped") else "failed",
            "reason": str(st.get("reason") or "")[:600],
            "findings": int(st["findings"]) if str(st.get("findings", "")).isdigit() else 0,
        }
        for name, st in list((payload.engine_status or {}).items())[:20]
    }
    summary = {
        "total_hosts": len(hosts_data),
        "up_hosts": len(hosts_data),
        "total_ports": sum(len(h["ports"]) for h in hosts_data if isinstance(h.get("ports"), list)),
        **counts,
        "total": len(findings),
        "total_findings": len(findings),
        **compute_risk(counts),
        "engine_status": engine_status,
        "incomplete": payload.status == "failed" or any(st["status"] != "ok" for st in engine_status.values()),
    }
    # Results that arrive after a stop are kept, but the scan stays stopped
    final_status = "stopped" if row["status"] == "stopped" else (payload.status or "completed")
    task = (payload.error or "Remote probe error")[:300] if final_status == "failed" else (
        "Stopped: partial results from remote probe" if final_status == "stopped" else "Completed via remote probe"
    )

    with conn:
        conn.execute("DELETE FROM findings WHERE scan_id = ?;", (sid,))
        insert_findings(conn, sid, row["org_id"], findings, "probe_agent")
        conn.execute(
            """
            UPDATE scans SET status = ?, progress = 100, current_task = ?, completed_at = ?,
                             hosts_json = ?, logs_json = ?, summary_json = ?
            WHERE id = ?;
            """,
            (final_status, task, datetime.now(timezone.utc).isoformat(), json.dumps(hosts_data), json.dumps(logs), json.dumps(summary), sid),
        )
    conn.close()
    if final_status != "stopped":
        notify_scan_finished(sid)

    return {"ok": True, "scan_id": sid, "findings_count": len(findings), "summary": summary}


# ==========================================
# 12. FRONTEND STATIC ASSETS & SPA ROUTING
# ==========================================

if FRONTEND_DIST.is_dir():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST / "assets")), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str):
        # Don't intercept API routes
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint non trovato.")

        dist_root = FRONTEND_DIST.resolve()
        if full_path:
            potential_file = (dist_root / full_path).resolve()
            if not potential_file.is_relative_to(dist_root):
                raise HTTPException(status_code=404, detail="Percorso non valido.")
            if potential_file.is_file():
                return FileResponse(potential_file)

        index_file = dist_root / "index.html"
        if index_file.is_file():
            # Asset names carry a hash: only this page must be fetched again after an update
            return FileResponse(index_file, headers={"Cache-Control": "no-cache"})

        return HTMLResponse("<h3>UrielScan: Frontend in fase di sviluppo/compilazione.</h3>")
else:
    @app.get("/", include_in_schema=False)
    async def root_fallback():
        return HTMLResponse("""
        <div style="font-family: sans-serif; padding: 40px; text-align: center;">
            <h1 style="color: #7c3aed;">UrielScan API Server Operativo</h1>
            <p>Il backend FastAPI è attivo e funzionante.</p>
        </div>
        """)
