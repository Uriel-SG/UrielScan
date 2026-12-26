import os
import re
import json
import time
import sqlite3
import base64
import secrets
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Iterable, List, Optional

from backend.crypto import open_value, seal_value

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
DB_PATH = Path(os.environ["URIELSCAN_DB_PATH"]) if os.environ.get("URIELSCAN_DB_PATH") else (DATA_DIR / "urielscan.db")

# Ensure directories exist
DATA_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


# Settings that are secrets: encrypted at rest, never returned by the API
SECRET_SETTINGS = {"ai_api_key", "notify_webhook_url"}
FINDING_STATUSES = {"open", "in_progress", "resolved", "false_positive"}
SEVERITIES = ("critical", "high", "medium", "low", "info")


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def _make_svg_base64(svg_str: str) -> str:
    b64 = base64.b64encode(svg_str.strip().encode("utf-8")).decode("utf-8")
    return f"data:image/svg+xml;base64,{b64}"


DEFAULT_MSSP_LOGO = ""

ACME_LOGO = _make_svg_base64("""
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 48" width="160" height="48">
  <defs>
    <linearGradient id="acmeGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0284c7" />
      <stop offset="100%" stop-color="#0369a1" />
    </linearGradient>
  </defs>
  <rect x="6" y="6" width="36" height="36" rx="8" fill="url(#acmeGrad)"/>
  <path d="M16 32 L24 16 L32 32 Z M20 28 L28 28" stroke="#ffffff" stroke-width="2.5" fill="none" stroke-linecap="round"/>
  <text x="50" y="26" font-family="system-ui, sans-serif" font-weight="700" font-size="14" fill="#0f172a">Acme FinTech</text>
  <text x="50" y="38" font-family="system-ui, sans-serif" font-size="9" fill="#64748b">Banking &amp; Securities S.p.A.</text>
</svg>
""")

NOVACLOUD_LOGO = _make_svg_base64("""
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 170 48" width="170" height="48">
  <defs>
    <linearGradient id="novaGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#059669" />
      <stop offset="100%" stop-color="#10b981" />
    </linearGradient>
  </defs>
  <circle cx="24" cy="24" r="18" fill="url(#novaGrad)"/>
  <path d="M24 14 V34 M14 24 H34" stroke="#ffffff" stroke-width="3" stroke-linecap="round"/>
  <text x="50" y="26" font-family="system-ui, sans-serif" font-weight="700" font-size="14" fill="#0f172a">NovaCloud</text>
  <text x="50" y="38" font-family="system-ui, sans-serif" font-size="9" fill="#059669">Healthcare Solutions</text>
</svg>
""")


def init_db() -> None:
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.executescript("""
    CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT
    );

    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'admin',
        totp_secret TEXT DEFAULT '',
        totp_enabled INTEGER NOT NULL DEFAULT 0,
        totp_pending_secret TEXT DEFAULT '',
        must_change_password INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS organizations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        industry TEXT,
        contact_name TEXT,
        contact_email TEXT,
        logo_data TEXT,
        target_scope TEXT,
        description TEXT,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS agents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        org_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        token_prefix TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'offline',
        last_seen TEXT,
        hostname TEXT DEFAULT '',
        ip_address TEXT DEFAULT '',
        os_info TEXT DEFAULT '',
        engines_json TEXT DEFAULT '{}',
        version TEXT DEFAULT '1.0.0',
        created_at TEXT NOT NULL,
        FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        org_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        targets TEXT NOT NULL,
        scan_profile TEXT NOT NULL DEFAULT 'standard',
        engines_json TEXT NOT NULL DEFAULT '["native"]',
        config_json TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'pending',
        progress INTEGER NOT NULL DEFAULT 0,
        current_task TEXT NOT NULL DEFAULT 'Inizializzazione...',
        started_at TEXT,
        completed_at TEXT,
        hosts_json TEXT NOT NULL DEFAULT '[]',
        summary_json TEXT NOT NULL DEFAULT '{}',
        logs_json TEXT NOT NULL DEFAULT '[]',
        ai_analysis_json TEXT NOT NULL DEFAULT '{}',
        FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        org_id INTEGER NOT NULL,
        host TEXT NOT NULL,
        port INTEGER,
        protocol TEXT DEFAULT 'tcp',
        service TEXT,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        cvss REAL DEFAULT 0.0,
        cve_ids TEXT,
        cwe_id TEXT,
        source_engine TEXT NOT NULL,
        description TEXT,
        evidence TEXT,
        remediation TEXT,
        mitre_tactic TEXT,
        mitre_technique TEXT,
        ai_insight TEXT,
        status TEXT NOT NULL DEFAULT 'open',
        created_at TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
        FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS schedules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        org_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        targets TEXT NOT NULL,
        frequency TEXT NOT NULL DEFAULT 'weekly',
        cron_expr TEXT,
        time_of_day TEXT DEFAULT '02:00',
        day_of_week TEXT DEFAULT 'MON',
        scan_config_json TEXT NOT NULL DEFAULT '{}',
        enabled INTEGER NOT NULL DEFAULT 1,
        last_run TEXT,
        next_run TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS reports (
        id TEXT PRIMARY KEY,
        scan_id INTEGER NOT NULL,
        org_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        classification TEXT DEFAULT 'CONFIDENZIALE - USO INTERNO',
        created_at TEXT NOT NULL,
        file_path TEXT NOT NULL,
        summary_json TEXT NOT NULL DEFAULT '{}',
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
        FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS ai_reports (
        id TEXT PRIMARY KEY,
        scan_id INTEGER,
        org_id INTEGER NOT NULL,
        mode TEXT NOT NULL,
        scope_type TEXT NOT NULL DEFAULT 'global',
        title TEXT NOT NULL,
        model_used TEXT DEFAULT 'local',
        locale TEXT DEFAULT 'en',
        prompt TEXT DEFAULT '',
        content_md TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL,
        FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS cve_intel_cache (
        cache_key TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS cloud_profiles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        org_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        provider TEXT NOT NULL,
        credentials_enc TEXT NOT NULL,
        region TEXT DEFAULT '',
        metadata_json TEXT DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS revoked_tokens (
        jti TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        username TEXT NOT NULL DEFAULT '',
        client_ip TEXT NOT NULL DEFAULT '',
        action TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        status INTEGER NOT NULL DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
    CREATE INDEX IF NOT EXISTS idx_findings_org ON findings(org_id);
    CREATE INDEX IF NOT EXISTS idx_scans_org ON scans(org_id);
    CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
    """)

    conn.commit()

    # Additive migrations for databases created by earlier releases
    for table, column, ddl in (
        ("scans", "agent_id", "INTEGER"),
        ("users", "must_change_password", "INTEGER NOT NULL DEFAULT 0"),
        ("users", "token_version", "INTEGER NOT NULL DEFAULT 0"),
        ("users", "totp_last_step", "INTEGER NOT NULL DEFAULT 0"),
        ("users", "disabled", "INTEGER NOT NULL DEFAULT 0"),
        ("users", "last_login", "TEXT DEFAULT ''"),
        ("schedules", "day_of_month", "INTEGER NOT NULL DEFAULT 1"),
        ("findings", "fingerprint", "TEXT NOT NULL DEFAULT ''"),
        ("findings", "first_seen_at", "TEXT NOT NULL DEFAULT ''"),
    ):
        existing = {col[1] for col in cursor.execute(f"PRAGMA table_info({table});").fetchall()}
        if column not in existing:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl};")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(org_id, fingerprint);")
    conn.commit()

    # Fingerprint findings stored before fingerprints existed, so triage and diffs cover past scans too
    stale = cursor.execute(
        "SELECT id, host, port, protocol, title, cve_ids, created_at FROM findings WHERE fingerprint = '';"
    ).fetchall()
    cursor.executemany(
        "UPDATE findings SET fingerprint = ?, first_seen_at = ? WHERE id = ?;",
        [(finding_fingerprint(dict(r)), r["created_at"], r["id"]) for r in stale],
    )

    # Encrypt secrets that earlier releases stored in clear
    for key in SECRET_SETTINGS:
        row = cursor.execute("SELECT value FROM settings WHERE key = ?;", (key,)).fetchone()
        if row and row["value"]:
            cursor.execute("UPDATE settings SET value = ? WHERE key = ?;", (seal_value(row["value"]), key))
    for row in cursor.execute("SELECT id, totp_secret, totp_pending_secret FROM users;").fetchall():
        cursor.execute(
            "UPDATE users SET totp_secret = ?, totp_pending_secret = ? WHERE id = ?;",
            (seal_value(row["totp_secret"] or ""), seal_value(row["totp_pending_secret"] or ""), row["id"]),
        )
    cursor.execute("DELETE FROM revoked_tokens WHERE expires_at < ?;", (int(time.time()),))
    conn.commit()

    # Mark DB initialized on first launch with default MSSP settings only
    # (demo organizations/scans are NOT auto-seeded; loadable manually from Settings)
    cursor.execute("SELECT value FROM settings WHERE key = 'db_initialized';")
    init_flag = cursor.fetchone()

    if not init_flag:
        default_settings = {
            "scanner_company_name": "UrielScan Purple Team MSSP",
            "scanner_company_logo": DEFAULT_MSSP_LOGO,
            "scanner_company_email": "security-ops@urielscan.io",
            "scanner_company_website": "https://urielscan.io",
            "scanner_company_address": "Cyber Defense Operations Center - Torre A, Milano, Italia",
            "report_footer": "UrielScan v1.0 - Documento Confidenziale di Valutazione Vulnerabilità e Sicurezza Purple Team",
            "ai_provider": "offline",
            "ai_api_key": "",
            "ai_model": "gpt-4o",
            "ai_base_url": "https://api.openai.com/v1",
            "db_initialized": "1",
        }
        for k, v in default_settings.items():
            cursor.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?);", (k, v))
        conn.commit()

    # Seed default admin user if users table is empty
    cursor.execute("SELECT COUNT(*) as count FROM users;")
    user_count = cursor.fetchone()["count"]
    if user_count == 0:
        from backend.auth import hash_password
        env_admin_pw = os.getenv("URIELSCAN_ADMIN_PASSWORD", "").strip()
        initial_pw = env_admin_pw if env_admin_pw else "admin"
        must_change = 0 if env_admin_pw else 1
        p_hash, p_salt = hash_password(initial_pw)
        now_iso = datetime.now(timezone.utc).isoformat()
        cursor.execute("""
            INSERT INTO users (username, password_hash, salt, role, totp_secret, totp_enabled, totp_pending_secret, must_change_password, created_at)
            VALUES (?, ?, ?, 'admin', '', 0, '', ?, ?);
        """, ("admin", p_hash, p_salt, must_change, now_iso))
        conn.commit()

    # Databases of earlier releases may hold the factory password without the flag that keeps it off the network.
    # Their hashes have no "pbkdf2_sha256$" prefix, so this looks at accounts not used since the update.
    from backend.auth import verify_password
    for row in cursor.execute(
        "SELECT id, salt, password_hash FROM users WHERE username = 'admin' AND must_change_password = 0 "
        "AND password_hash NOT LIKE 'pbkdf2_sha256$%';"
    ).fetchall():
        if verify_password("admin", row["salt"], row["password_hash"]):
            cursor.execute("UPDATE users SET must_change_password = 1 WHERE id = ?;", (row["id"],))
    conn.commit()

    # Clear legacy purple-shield placeholder SVG if still present in scanner_company_logo
    cursor.execute("SELECT value FROM settings WHERE key = 'scanner_company_logo';")
    logo_row = cursor.fetchone()
    if logo_row and isinstance(logo_row["value"], str):
        val = logo_row["value"].strip()
        if val.startswith("data:image/svg+xml;base64,"):
            try:
                decoded = base64.b64decode(val.split("base64,", 1)[1]).decode("utf-8", errors="ignore")
                if "shieldGrad" in decoded or "PURPLE TEAM MSSP" in decoded:
                    cursor.execute("UPDATE settings SET value = '' WHERE key = 'scanner_company_logo';")
                    conn.commit()
            except Exception:
                pass

    conn.close()

    if os.name == "posix":
        for path, mode in ((DATA_DIR, 0o700), (REPORTS_DIR, 0o700), (DB_PATH, 0o600)):
            try:
                os.chmod(path, mode)
            except OSError:
                pass


def seed_demo_data() -> None:
    """Add the sample organizations. The provider profile and the AI key already configured are left alone."""
    conn = get_db_connection()
    cursor = conn.cursor()
    _seed_demo_data(cursor)
    cursor.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('db_initialized', '1');")
    conn.commit()
    conn.close()


def _seed_demo_data(cursor: sqlite3.Cursor) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()

    # 1. Organizations (reserved .example names: the demo must never point at somebody's real domain)
    cursor.execute("""
        INSERT INTO organizations (name, industry, contact_name, contact_email, logo_data, target_scope, description, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        "Acme FinTech S.p.A.",
        "Financial Services & Banking",
        "Marco Rossi (CISO)",
        "m.rossi@acme-fintech.example",
        ACME_LOGO,
        "192.168.1.10, 192.168.1.15, 192.168.1.25, api.acme-fintech.example, portal.acme-fintech.example",
        "Infrastruttura di core banking, API gateway per pagamenti PSD2 e portale online banking.",
        now_iso
    ))
    org1_id = cursor.lastrowid

    cursor.execute("""
        INSERT INTO organizations (name, industry, contact_name, contact_email, logo_data, target_scope, description, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        "NovaCloud Healthcare",
        "Sanità Digitale & Ricerca Clinica",
        "Dott.ssa Elena Bianchi",
        "e.bianchi@novacloud-health.example",
        NOVACLOUD_LOGO,
        "ehr.novacloud-health.example, hl7-broker.novacloud-health.example, 10.200.4.0/24",
        "Piattaforma Fascicolo Sanitario Elettronico e nodi di scambio dati sanitari HL7/FHIR.",
        now_iso
    ))
    org2_id = cursor.lastrowid

    # 3. Demo Scan for Org 1
    hosts = [
        {
            "ip": "192.168.1.10",
            "hostname": "api.acme-fintech.example",
            "os": "Linux 5.15 (Ubuntu 22.04 LTS)",
            "ports": [
                {"port": 80, "protocol": "tcp", "service": "http", "product": "nginx", "version": "1.18.0", "state": "open"},
                {"port": 443, "protocol": "tcp", "service": "https", "product": "nginx (OpenSSL 1.1.1f)", "version": "1.18.0", "state": "open"},
                {"port": 8080, "protocol": "tcp", "service": "http-proxy", "product": "Apache Tomcat / Spring Boot", "version": "9.0.41", "state": "open"}
            ]
        },
        {
            "ip": "192.168.1.15",
            "hostname": "portal.acme-fintech.example",
            "os": "Linux (Debian 11)",
            "ports": [
                {"port": 80, "protocol": "tcp", "service": "http", "product": "Apache httpd", "version": "2.4.49", "state": "open"},
                {"port": 443, "protocol": "tcp", "service": "ssl/https", "product": "Apache httpd", "version": "2.4.49", "state": "open"},
                {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH", "version": "8.4p1", "state": "open"}
            ]
        },
        {
            "ip": "192.168.1.25",
            "hostname": "db-internal.acme-fintech.example",
            "os": "Windows Server 2019 Standard",
            "ports": [
                {"port": 445, "protocol": "tcp", "service": "microsoft-ds", "product": "Windows SMB", "version": "SMBv2/v3", "state": "open"},
                {"port": 3389, "protocol": "tcp", "service": "ms-wbt-server", "product": "Microsoft Terminal Services RDP", "version": "10.0", "state": "open"},
                {"port": 6379, "protocol": "tcp", "service": "redis", "product": "Redis Key-Value Store", "version": "6.0.9", "state": "open"}
            ]
        }
    ]

    summary = {
        "total_hosts": 3,
        "up_hosts": 3,
        "total_ports": 9,
        "total_findings": 10,
        "critical": 2,
        "high": 3,
        "medium": 3,
        "low": 1,
        "info": 1,
        "risk_score": 88,
        "risk_label": "CRITICO",
        "engines_used": ["native_net", "native_web", "nmap", "nuclei"]
    }

    logs = [
        {"time": "10:00:01", "level": "INFO", "msg": "Inizializzazione scansione Purple Team per Acme FinTech S.p.A."},
        {"time": "10:00:03", "level": "INFO", "msg": "Risoluzione target e verifica raggiungibilità host: 3 host rilevati attivi"},
        {"time": "10:00:15", "level": "INFO", "msg": "Esecuzione Nmap Port & Service Discovery completata con 9 porte aperte"},
        {"time": "10:00:30", "level": "WARN", "msg": "[NMAP NSE] Rilevata vulnerabilità Apache Path Traversal su 192.168.1.15:80 (CVE-2021-41773)"},
        {"time": "10:00:45", "level": "WARN", "msg": "[NUCLEI] Individuata vulnerabilità Remote Code Execution Spring4Shell su api.acme-fintech.example (CVE-2022-22965)"},
        {"time": "10:01:00", "level": "WARN", "msg": "[NATIVE NET] Servizio Redis non autenticato rilevato su 192.168.1.25:6379"},
        {"time": "10:01:15", "level": "WARN", "msg": "[NATIVE WEB] Repository Git esposto pubblicamente: /.git/HEAD accessibile su portal.acme-fintech.example"},
        {"time": "10:01:25", "level": "INFO", "msg": "Analisi Purple Team AI generata con successo. Scansione completata."}
    ]

    ai_analysis = {
        "provider_used": "Purple Team Smart Heuristic Engine (Offline / Standalone)",
        "risk_rating": "CRITICO (88/100)",
        "executive_summary": "La valutazione di sicurezza condotta sull'infrastruttura di Acme FinTech ha evidenziato vulnerabilità di estrema gravità che consentono l'esecuzione di codice arbitrario da remoto (RCE) e l'accesso diretto alla memoria dati. Due vettori critici (Apache CVE-2021-41773 e Spring4Shell CVE-2022-22965) permettono a un attaccante non autenticato di ottenere il controllo iniziale della DMZ, con conseguente movimento laterale facilitato dall'assenza di autenticazione su Redis e debolezza nelle firme SMB.",
        "attack_paths": [
            {
                "step": 1,
                "title": "Accesso Iniziale & Esecuzione Codice Remoto",
                "details": "L'attaccante sfrutta la vulnerabilità di Path Traversal su Apache 2.4.49 (CVE-2021-41773) o la deserializzazione in Spring Framework (CVE-2022-22965) per eseguire codice con privilegi www-data sull'API Gateway.",
                "mitre": "T1190 - Exploit Public-Facing Application"
            },
            {
                "step": 2,
                "title": "Credential Dumping & Information Disclosure",
                "details": "Tramite l'esposizione della directory /.git/ sul portale web e l'interrogazione diretta di Redis esposto senza password, l'attaccante estrae token di sessione, chiavi JWT e credenziali del database bancario.",
                "mitre": "T1552 - Unsecured Credentials"
            },
            {
                "step": 3,
                "title": "Movimento Laterale & Compromissione Database",
                "details": "Utilizzando le credenziali sottratte e la sessione SMB non firmata su 192.168.1.25, l'avversario esegue dump dei dati finanziari e stabilisce persistenza tramite RDP.",
                "mitre": "T1021.002 - SMB/Windows Admin Shares"
            }
        ],
        "remediation_plan": [
            {
                "priority": "P0 - Immediata (Entro 4 ore)",
                "action": "Aggiornare immediatamente Apache HTTP Server a versione >= 2.4.51 e Spring Boot Framework a versione supportata patchata.",
                "command": "apt-get update && apt-get install --only-upgrade apache2"
            },
            {
                "priority": "P0 - Immediata (Entro 8 ore)",
                "action": "Abilitare l'autenticazione obbligatoria (requirepass) su Redis ed effettuare il bind esclusivo su localhost (127.0.0.1) o interfaccia isolata di backend.",
                "command": "redis-cli CONFIG SET requirepass <StrongPassword>; bind 127.0.0.1 in redis.conf"
            },
            {
                "priority": "P1 - Alta (Entro 24 ore)",
                "action": "Rimuovere la cartella .git dai deployment di produzione e configurare Nginx per bloccare tassativamente l'accesso a file nascosti dotfile.",
                "command": "location ~ /\\.(?!well-known) { deny all; return 404; }"
            },
            {
                "priority": "P2 - Media (Entro 72 ore)",
                "action": "Attivare SMB Signing obbligatorio sui domain controller e server Windows tramite Group Policy (GPO).",
                "command": "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force"
            }
        ],
        "mitre_mapping": [
            {"tactic": "Initial Access", "technique": "T1190 - Exploit Public-Facing Application", "count": 2},
            {"tactic": "Credential Access", "technique": "T1552 - Unsecured Credentials", "count": 2},
            {"tactic": "Lateral Movement", "technique": "T1021.002 - SMB/Windows Admin Shares", "count": 1},
            {"tactic": "Discovery", "technique": "T1046 - Network Service Discovery", "count": 3}
        ]
    }

    cursor.execute("""
        INSERT INTO scans (org_id, name, targets, scan_profile, engines_json, config_json, status, progress, current_task, started_at, completed_at, hosts_json, summary_json, logs_json, ai_analysis_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        org1_id,
        "Audit Perimetrale e Applicativo Q4 - Acme FinTech",
        "192.168.1.10, 192.168.1.15, 192.168.1.25",
        "full_purple",
        json.dumps(["native_net", "native_web", "nmap", "nuclei"]),
        json.dumps({"ports": "top-100", "nse_category": "vuln,safe,discovery"}),
        "completed",
        100,
        "Analisi completata con successo",
        now_iso,
        now_iso,
        json.dumps(hosts),
        json.dumps(summary),
        json.dumps(logs),
        json.dumps(ai_analysis)
    ))
    scan1_id = cursor.lastrowid

    # 4. Findings for Scan 1
    demo_findings = [
        (
            scan1_id, org1_id, "192.168.1.15", 80, "tcp", "http",
            "Apache HTTP Server 2.4.49 - Path Traversal & Remote Code Execution",
            "critical", 9.8, "CVE-2021-41773, CVE-2021-42013", "CWE-22", "nmap",
            "È stata riscontrata una vulnerabilità critica di path traversal e potenziale esecuzione di codice arbitrario in Apache HTTP Server 2.4.49 tramite payload URL codificati.",
            "curl -s --path-as-is 'http://192.168.1.15/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd'\nRisposta: root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
            "Aggiornare tempestivamente Apache HTTP Server alla release 2.4.51 o successiva. Verificare che l'opzione 'Require all denied' sia applicata alla directory root nella configurazione httpd.conf.",
            "Initial Access", "T1190 - Exploit Public-Facing Application",
            "Vulnerabilità critica ampiamente sfruttata da ransomware e botnet per ottenere shell iniziale nel perimetro esposto."
        ),
        (
            scan1_id, org1_id, "192.168.1.10", 8080, "tcp", "http-proxy",
            "Spring Framework RCE (Spring4Shell)",
            "critical", 9.8, "CVE-2022-22965", "CWE-94", "nuclei",
            "Applicazione Spring MVC o Spring WebFlux vulnerabile a Remote Code Execution tramite Data Binding su JDK 9+.",
            "Nuclei Template [CVE-2022-22965] MATCHED:\nPOST /api/v1/customer/profile HTTP/1.1\nclass.module.classLoader.resources.context.parent.pipeline.first.pattern=%25%7Bc2%7Di",
            "Aggiornare Spring Framework alle versioni 5.3.18+, 5.2.20+ o aggiornare Spring Boot a 2.6.6+ / 2.5.12+.",
            "Execution", "T1203 - Exploitation for Client Execution",
            "Permette la creazione di webshell persistente nella directory radice di Tomcat."
        ),
        (
            scan1_id, org1_id, "192.168.1.25", 6379, "tcp", "redis",
            "Istanza Redis Esposta Senza Autenticazione",
            "high", 8.2, "", "CWE-306", "native_net",
            "Il server Redis accetta comandi non autenticati sulla porta pubblica, esponendo l'intera cache in memoria e consentendo potenzialmente la scrittura di file arbitrari.",
            "Native Banner Grab: Comandi INFO e PING accettati senza password.\nredis_version:6.0.9\nos:Linux 5.4.0\nconnected_clients:12\nused_memory_human:450.2M",
            "Configurare la direttiva 'requirepass' con una password robusta in redis.conf e limitare l'ascolto alla sola interfaccia di loopback ('bind 127.0.0.1').",
            "Credential Access", "T1552 - Unsecured Credentials",
            "Un attaccante può eseguire flushall, leggere chiavi API o sovrascrivere authorized_keys via Redis."
        ),
        (
            scan1_id, org1_id, "192.168.1.15", 80, "tcp", "http",
            "Esposizione Pubblica del Repository Git (/.git/)",
            "high", 7.5, "", "CWE-538", "native_web",
            "La directory di versionamento /.git/ è accessibile via HTTP, permettendo l'estrazione integrale del codice sorgente e delle configurazioni storiche.",
            "GET /.git/HEAD -> HTTP 200 OK\nref: refs/heads/production\nGET /.git/config -> HTTP 200 OK (contiene remote origin GitHub con token aziendale)",
            "Bloccare immediatamente l'accesso alla directory /.git nella configurazione del web server e rigenerare tutti i token/secret contenuti nei commit.",
            "Information Disclosure", "T1552.001 - Credentials in Files",
            "Rischio di leakage totale di algoritmi di business logic, database credentials e webhook segreti."
        ),
        (
            scan1_id, org1_id, "192.168.1.25", 445, "tcp", "microsoft-ds",
            "SMB Signing Non Obbligatorio (Rischio NTLM Relay)",
            "high", 7.4, "", "CWE-311", "nmap",
            "Il server SMB supporta la firma digitale ma non ne richiede l'uso obbligatorio, esponendo la rete a violazioni di integrity e NTLM Relay.",
            "Nmap NSE script [smb2-security-mode]:\nMessage signing enabled but not required\nAuthentication level: NTLMv2 supported",
            "Abilitare la richiesta obbligatoria di firma SMB impostando 'Digitally sign communications (always)' via Criteri di Gruppo di Windows.",
            "Lateral Movement", "T1557.001 - LLMNR/NBT-NS Poisoning and Relay",
            "Facilita attacchi di tipo Man-In-The-Middle e relay delle sessioni per guadagnare privilegi di Domain Admin."
        ),
        (
            scan1_id, org1_id, "192.168.1.10", 443, "tcp", "https",
            "Configurazione CORS Insicura (Origin Wildcard con Credentials)",
            "medium", 6.5, "", "CWE-942", "native_web",
            "L'applicazione riflette header Origin arbitrari con Access-Control-Allow-Credentials: true, consentendo attacchi di Cross-Origin Data Theft.",
            "Request Header: Origin: https://evil.urielscan.test\nResponse: Access-Control-Allow-Origin: https://evil.urielscan.test\nAccess-Control-Allow-Credentials: true",
            "Restringere gli host consentiti negli header CORS a una whitelist rigorosa di domini affidabili aziendali.",
            "Initial Access", "T1189 - Drive-by Compromise",
            "Un sito terzo può eseguire chiamate autenticate per conto dell'utente bancario loggato."
        ),
        (
            scan1_id, org1_id, "192.168.1.10", 443, "tcp", "https",
            "Cifratura SSL/TLS Deprecata (Supporto TLS 1.0 e TLS 1.1)",
            "medium", 5.9, "", "CWE-326", "native_net",
            "Il server negozia connessioni utilizzando protocolli TLS obsoleti soggetti a debolezze note (BEAST, POODLE).",
            "Native SSL Probe: Negoziazione riuscita con TLSv1.0 (Cipher: TLS_RSA_WITH_AES_128_CBC_SHA)",
            "Disabilitare TLS 1.0 e TLS 1.1 nel server web. Supportare esclusivamente TLS 1.2 e TLS 1.3 con cipher suite moderne (ECDHE+AES-GCM).",
            "Defense Evasion", "T1573 - Encrypted Channel",
            "Non conforme agli standard PCI-DSS 4.0 e normative bancarie."
        ),
        (
            scan1_id, org1_id, "192.168.1.15", 443, "tcp", "https",
            "Mancanza degli Header di Sicurezza HTTP Fondamentali",
            "medium", 5.0, "", "CWE-693", "native_web",
            "Gli header HSTS, Content-Security-Policy (CSP) e X-Frame-Options non sono implementati.",
            "Missing Security Headers:\n- Strict-Transport-Security\n- Content-Security-Policy\n- X-Frame-Options\n- X-Content-Type-Options",
            "Configurare il web server per inviare header HSTS (max-age=31536000), X-Frame-Options: DENY e una policy CSP restrittiva.",
            "Impact", "T1498 - Network Denial of Service",
            "Espone gli utenti a man-in-the-middle di downgrade HTTP e clickjacking su form riservati."
        ),
        (
            scan1_id, org1_id, "192.168.1.10", 80, "tcp", "http",
            "Information Disclosure: Header Server & X-Powered-By Esposti",
            "low", 3.7, "", "CWE-200", "native_web",
            "Le risposte HTTP rivelano l'esatta versione dei software utilizzati.",
            "Server: nginx/1.18.0\nX-Powered-By: PHP/7.4.33",
            "Disattivare server_tokens in Nginx ('server_tokens off;') e rimuovere l'header expose_php in php.ini.",
            "Reconnaissance", "T1592 - Gather Victim Host Information",
            "Semplifica la selezione di exploit specifici da parte di attaccanti esterni."
        ),
        (
            scan1_id, org1_id, "192.168.1.25", 3389, "tcp", "ms-wbt-server",
            "Servizio Microsoft Remote Desktop (RDP) Attivo",
            "info", 0.0, "", "CWE-200", "native_net",
            "Porta RDP 3389 aperta e in ascolto. Richiede Network Level Authentication (NLA).",
            "RDP NLA abilitato. Certificato SSL emesso per db-internal.acme-fintech.example",
            "Isolare l'accesso RDP tramite VPN aziendale con autenticazione multifattore (MFA). Non esporre direttamente su Internet.",
            "Discovery", "T1046 - Network Service Discovery",
            "Best practice di monitoraggio e segmentazione perimetrale."
        )
    ]

    columns = (
        "host", "port", "protocol", "service", "title", "severity", "cvss", "cve_ids", "cwe_id", "source_engine",
        "description", "evidence", "remediation", "mitre_tactic", "mitre_technique", "ai_insight",
    )
    insert_findings(cursor, scan1_id, org1_id, [dict(zip(columns, f[2:])) for f in demo_findings])

    # 5. Demo Schedules
    cursor.execute("""
        INSERT INTO schedules (org_id, name, targets, frequency, time_of_day, day_of_week, scan_config_json, enabled, last_run, next_run, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        org1_id,
        "Scansione Settimanale Purple Team FinTech",
        "192.168.1.10, 192.168.1.15, 192.168.1.25",
        "weekly",
        "02:00",
        "MON",
        json.dumps({"profile": "full_purple", "engines": ["native_net", "native_web", "nmap", "nuclei"]}),
        0,  # demo schedules are disabled: enabling them would start real scans
        None,
        None,
        now_iso
    ))

    cursor.execute("""
        INSERT INTO schedules (org_id, name, targets, frequency, time_of_day, day_of_week, scan_config_json, enabled, last_run, next_run, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        org2_id,
        "Audit Quotidiano Vulnerabilità Web & HL7 Healthcare",
        "ehr.novacloud-health.example, hl7-broker.novacloud-health.example",
        "daily",
        "04:30",
        "*",
        json.dumps({"profile": "web_ssl_audit", "engines": ["native_web", "native_net"]}),
        0,
        None,
        None,
        now_iso
    ))


# ==========================================
# FINDINGS: NORMALIZATION, IDENTITY, STORAGE
# ==========================================

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _as_text(val: Any, limit: int = 20_000) -> str:
    """Flatten engine/probe output to bounded text (lists become 'a, b')."""
    if val is None:
        return ""
    if isinstance(val, (list, tuple, set)):
        val = ", ".join(str(v) for v in val if v not in (None, ""))
    elif isinstance(val, dict):
        val = json.dumps(val, ensure_ascii=False)
    text = str(val).replace("\x00", "")
    return text if len(text) <= limit else text[:limit] + "\n[...truncated]"


def _as_port(val: Any) -> Optional[int]:
    try:
        port = int(val)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _as_cvss(val: Any) -> float:
    try:
        score = float(val)
    except (TypeError, ValueError):
        return 0.0
    return min(10.0, max(0.0, score)) if score == score else 0.0


def normalize_severity(val: Any) -> str:
    sev = str(val or "").strip().lower()
    return sev if sev in SEVERITIES else "info"


def finding_fingerprint(f: Dict[str, Any]) -> str:
    """Stable identity of an issue across scans: same asset, same port, same problem.

    Counters inside titles ("... (3 assenti)") change between runs and are ignored.
    """
    title = re.sub(r"\(\s*\d+[^)]*\)", "", _as_text(f.get("title"), 500))
    title = re.sub(r"\s+", " ", title).strip().lower()
    cves = ",".join(sorted({c.upper() for c in _CVE_RE.findall(_as_text(f.get("cve_ids"), 4000))}))
    basis = "|".join((
        _as_text(f.get("host"), 500).strip().lower(),
        str(_as_port(f.get("port")) or 0),
        _as_text(f.get("protocol") or "tcp", 20).lower(),
        title,
        cves,
    ))
    return hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:32]


def insert_findings(
    db: Any, scan_id: int, org_id: int, findings: Iterable[Dict[str, Any]], default_engine: str = "native"
) -> int:
    """Store findings of one scan (db is a connection or cursor inside a transaction).

    An issue already triaged for the same customer keeps its triage: a false positive stays a false positive
    and work in progress stays in progress. Something marked resolved that shows up again is open.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    count = 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        fingerprint = finding_fingerprint(f)
        previous = db.execute(
            """
            SELECT status, first_seen_at, created_at FROM findings
            WHERE org_id = ? AND fingerprint = ? AND scan_id != ? ORDER BY id DESC LIMIT 1;
            """,
            (org_id, fingerprint, scan_id),
        ).fetchone()
        status, first_seen = "open", now_iso
        if previous:
            first_seen = previous["first_seen_at"] or previous["created_at"] or now_iso
            if previous["status"] in ("false_positive", "in_progress"):
                status = previous["status"]
        db.execute(
            """
            INSERT INTO findings (
                scan_id, org_id, host, port, protocol, service,
                title, severity, cvss, cve_ids, cwe_id, source_engine,
                description, evidence, remediation, mitre_tactic, mitre_technique,
                ai_insight, status, created_at, fingerprint, first_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                scan_id, org_id,
                _as_text(f.get("host"), 500), _as_port(f.get("port")),
                _as_text(f.get("protocol") or "tcp", 20), _as_text(f.get("service"), 200),
                _as_text(f.get("title"), 500) or "Finding", normalize_severity(f.get("severity")),
                _as_cvss(f.get("cvss")), _as_text(f.get("cve_ids"), 4000), _as_text(f.get("cwe_id"), 200),
                _as_text(f.get("source_engine"), 100) or default_engine,
                _as_text(f.get("description")), _as_text(f.get("evidence")), _as_text(f.get("remediation")),
                _as_text(f.get("mitre_tactic"), 200), _as_text(f.get("mitre_technique"), 200),
                _as_text(f.get("ai_insight")), status, now_iso, fingerprint, first_seen,
            ),
        )
        count += 1
    return count


def severity_counts(findings: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    for f in findings:
        counts[normalize_severity(f.get("severity"))] += 1
    return counts


def compute_risk(counts: Dict[str, int]) -> Dict[str, Any]:
    score = min(100, counts.get("critical", 0) * 25 + counts.get("high", 0) * 15
                + counts.get("medium", 0) * 5 + counts.get("low", 0) * 2)
    label = "CRITICO" if score >= 75 else ("ALTO" if score >= 50 else ("MEDIO" if score >= 25 else "BASSO"))
    return {"risk_score": score, "risk_label": label}


def compare_scans(base_id: int, scan_id: int) -> Dict[str, List[Dict[str, Any]]]:
    """Findings that appeared, disappeared or persisted between two scans."""
    base = {f["fingerprint"]: f for f in get_findings_for_scan(base_id)}
    current = {f["fingerprint"]: f for f in get_findings_for_scan(scan_id)}
    return {
        "new": [f for fp, f in current.items() if fp not in base],
        "resolved": [f for fp, f in base.items() if fp not in current],
        "persisting": [f for fp, f in current.items() if fp in base],
    }


def _target_set(targets: str) -> str:
    return ",".join(sorted({t.lower() for t in re.split(r"[\s,;]+", targets or "") if t}))


def find_previous_scan(scan: Dict[str, Any]) -> Optional[int]:
    """Latest completed scan of the same organization against the same set of targets, before this one."""
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT id, targets FROM scans WHERE org_id = ? AND id < ? AND status = 'completed' ORDER BY id DESC LIMIT 500;",
        (scan["org_id"], scan["id"]),
    ).fetchall()
    conn.close()
    wanted = _target_set(scan.get("targets", ""))
    return next((r["id"] for r in rows if _target_set(r["targets"]) == wanted), None)


def recover_interrupted_scans() -> int:
    """At startup no local scan can be running: whatever still says so died with the previous process."""
    conn = get_db_connection()
    with conn:
        cur = conn.execute(
            """
            UPDATE scans SET status = 'failed', completed_at = ?, current_task = ?
            WHERE agent_id IS NULL AND status IN ('running', 'queued', 'pending');
            """,
            (datetime.now(timezone.utc).isoformat(), "Interrotta dal riavvio del server / Interrupted by server restart"),
        )
    conn.close()
    return cur.rowcount


def fail_orphaned_probe_scans(max_silence_hours: float = 6.0) -> int:
    """Fail remote scans whose probe was deleted or has not been heard from for hours."""
    cutoff = datetime.fromtimestamp(time.time() - max_silence_hours * 3600, timezone.utc).isoformat()
    conn = get_db_connection()
    with conn:
        cur = conn.execute(
            """
            UPDATE scans SET status = 'failed', completed_at = ?, current_task = ?
            WHERE agent_id IS NOT NULL AND (
                (status = 'running' AND started_at < ? AND NOT EXISTS (
                    SELECT 1 FROM agents a WHERE a.id = scans.agent_id AND a.last_seen >= ?))
                OR (status IN ('running', 'queued') AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.id = scans.agent_id))
            );
            """,
            (datetime.now(timezone.utc).isoformat(), "Probe remota non raggiungibile / Remote probe unreachable", cutoff, cutoff),
        )
    conn.close()
    return cur.rowcount


# Helper DB queries
def get_settings() -> Dict[str, str]:
    conn = get_db_connection()
    rows = conn.execute("SELECT key, value FROM settings;").fetchall()
    conn.close()
    return {r["key"]: open_value(r["value"]) if r["key"] in SECRET_SETTINGS else r["value"] for r in rows}


def update_settings(settings_dict: Dict[str, Any]) -> None:
    conn = get_db_connection()
    with conn:
        for k, v in settings_dict.items():
            val = str(v) if v is not None else ""
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?);",
                (k, seal_value(val) if k in SECRET_SETTINGS else val),
            )
    conn.close()


def get_organizations() -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute("""
        SELECT o.*,
               (SELECT COUNT(*) FROM scans s WHERE s.org_id = o.id) as scans_count,
               (SELECT COUNT(*) FROM findings f WHERE f.org_id = o.id AND f.status = 'open') as open_vulns_count
        FROM organizations o
        ORDER BY o.name ASC;
    """).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_organization_by_id(org_id: int) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute("""
        SELECT o.*,
               (SELECT COUNT(*) FROM scans s WHERE s.org_id = o.id) as scans_count,
               (SELECT COUNT(*) FROM findings f WHERE f.org_id = o.id AND f.status = 'open') as open_vulns_count
        FROM organizations o
        WHERE o.id = ?;
    """, (org_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def create_organization(data: Dict[str, Any]) -> int:
    conn = get_db_connection()
    now_iso = datetime.now(timezone.utc).isoformat()
    with conn:
        cur = conn.execute("""
            INSERT INTO organizations (name, industry, contact_name, contact_email, logo_data, target_scope, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """, (
            data.get("name"),
            data.get("industry", ""),
            data.get("contact_name", ""),
            data.get("contact_email", ""),
            data.get("logo_data", ""),
            data.get("target_scope", ""),
            data.get("description", ""),
            now_iso
        ))
        org_id = cur.lastrowid
    conn.close()
    return org_id


def update_organization(org_id: int, data: Dict[str, Any]) -> bool:
    conn = get_db_connection()
    with conn:
        cur = conn.execute("""
            UPDATE organizations SET
                name = COALESCE(?, name),
                industry = COALESCE(?, industry),
                contact_name = COALESCE(?, contact_name),
                contact_email = COALESCE(?, contact_email),
                logo_data = COALESCE(?, logo_data),
                target_scope = COALESCE(?, target_scope),
                description = COALESCE(?, description)
            WHERE id = ?;
        """, (
            data.get("name"),
            data.get("industry"),
            data.get("contact_name"),
            data.get("contact_email"),
            data.get("logo_data"),
            data.get("target_scope"),
            data.get("description"),
            org_id
        ))
        updated = cur.rowcount > 0
    conn.close()
    return updated


def delete_organization(org_id: int) -> bool:
    conn = get_db_connection()
    with conn:
        cur = conn.execute("DELETE FROM organizations WHERE id = ?;", (org_id,))
        deleted = cur.rowcount > 0
    conn.close()
    return deleted


def get_scans(org_id: Optional[int] = None, ids: Optional[List[int]] = None) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    if ids is not None:
        marks = ",".join("?" * len(ids))
        rows = conn.execute(f"""
            SELECT s.*, o.name as org_name, a.name as agent_name
            FROM scans s
            JOIN organizations o ON s.org_id = o.id
            LEFT JOIN agents a ON s.agent_id = a.id
            WHERE s.id IN ({marks})
            ORDER BY s.id DESC;
        """, ids).fetchall()
        conn.close()
        return [_scan_dict(r) for r in rows]
    if org_id:
        rows = conn.execute("""
            SELECT s.*, o.name as org_name, a.name as agent_name
            FROM scans s
            JOIN organizations o ON s.org_id = o.id
            LEFT JOIN agents a ON s.agent_id = a.id
            WHERE s.org_id = ?
            ORDER BY s.id DESC;
        """, (org_id,)).fetchall()
    else:
        rows = conn.execute("""
            SELECT s.*, o.name as org_name, a.name as agent_name
            FROM scans s
            JOIN organizations o ON s.org_id = o.id
            LEFT JOIN agents a ON s.agent_id = a.id
            ORDER BY s.id DESC;
        """).fetchall()
    conn.close()

    return [_scan_dict(r) for r in rows]


def _scan_dict(row: sqlite3.Row) -> Dict[str, Any]:
    """Decode the JSON columns once and drop the raw copies (they doubled every API response)."""
    item = dict(row)
    for name, empty in (("engines", "[]"), ("config", "{}"), ("summary", "{}"), ("hosts", "[]"), ("logs", "[]"), ("ai_analysis", "{}")):
        item[name] = json.loads(item.pop(f"{name}_json", None) or empty)
    return item


def get_scan_by_id(scan_id: int) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute("""
        SELECT s.*, o.name as org_name, o.logo_data as org_logo, o.target_scope as org_scope, a.name as agent_name
        FROM scans s
        JOIN organizations o ON s.org_id = o.id
        LEFT JOIN agents a ON s.agent_id = a.id
        WHERE s.id = ?;
    """, (scan_id,)).fetchone()
    conn.close()
    if not row:
        return None

    return _scan_dict(row)


def get_findings_for_scan(scan_id: int) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute("""
        SELECT * FROM findings WHERE scan_id = ? ORDER BY
        CASE severity
            WHEN 'critical' THEN 1
            WHEN 'high' THEN 2
            WHEN 'medium' THEN 3
            WHEN 'low' THEN 4
            ELSE 5
        END ASC, cvss DESC;
    """, (scan_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_finding_status(finding_id: int, status: str) -> bool:
    conn = get_db_connection()
    with conn:
        cur = conn.execute("UPDATE findings SET status = ? WHERE id = ?;", (status, finding_id))
        updated = cur.rowcount > 0
    conn.close()
    return updated


def get_dashboard_stats(org_id: Optional[int] = None) -> Dict[str, Any]:
    conn = get_db_connection()
    params = (org_id,) if org_id else ()
    org_filter = "WHERE org_id = ?" if org_id else ""

    total_scans = conn.execute(f"SELECT COUNT(*) FROM scans {org_filter};", params).fetchone()[0]
    active_scans = conn.execute(f"SELECT COUNT(*) FROM scans {'WHERE org_id = ? AND' if org_id else 'WHERE'} status = 'running';", params).fetchone()[0]
    total_orgs = 1 if org_id else conn.execute("SELECT COUNT(*) FROM organizations;").fetchone()[0]

    # Findings counts by severity
    # Triaged-away findings must not keep the posture red
    f_filter = "WHERE status NOT IN ('resolved', 'false_positive')" + (" AND org_id = ?" if org_id else "")
    findings_stats = conn.execute(f"""
        SELECT
            COUNT(*) as total,
            SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) as critical,
            SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) as high,
            SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END) as medium,
            SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END) as low,
            SUM(CASE WHEN severity = 'info' THEN 1 ELSE 0 END) as info
        FROM findings {f_filter};
    """, params).fetchone()

    # Recent scans
    recent_scans = conn.execute(f"""
        SELECT s.id, s.name, s.status, s.progress, s.started_at, s.completed_at, s.summary_json, o.name as org_name
        FROM scans s
        JOIN organizations o ON s.org_id = o.id
        {org_filter}
        ORDER BY s.id DESC LIMIT 5;
    """, params).fetchall()

    conn.close()

    recent_list = []
    for s in recent_scans:
        item = dict(s)
        item["summary"] = json.loads(item.get("summary_json") or "{}")
        recent_list.append(item)

    crit = findings_stats["critical"] or 0
    high = findings_stats["high"] or 0
    med = findings_stats["medium"] or 0
    risk_score = compute_risk({"critical": crit, "high": high, "medium": med, "low": findings_stats["low"] or 0})["risk_score"]

    return {
        "total_scans": total_scans,
        "active_scans": active_scans,
        "total_orgs": total_orgs,
        "risk_score": risk_score,
        "findings": {
            "total": findings_stats["total"] or 0,
            "critical": crit,
            "high": high,
            "medium": med,
            "low": findings_stats["low"] or 0,
            "info": findings_stats["info"] or 0
        },
        "recent_scans": recent_list
    }


# ==========================================
# USER & AUTH DATABASE HELPERS
# ==========================================

def _user_dict(row: sqlite3.Row) -> Dict[str, Any]:
    user = dict(row)
    user["totp_secret"] = open_value(user.get("totp_secret"))
    user["totp_pending_secret"] = open_value(user.get("totp_pending_secret"))
    return user


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM users WHERE username = ?;", (username,)).fetchone()
    conn.close()
    return _user_dict(row) if row else None


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM users WHERE id = ?;", (user_id,)).fetchone()
    conn.close()
    return _user_dict(row) if row else None


def list_users() -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT id, username, role, totp_enabled, must_change_password, disabled, last_login, created_at
        FROM users ORDER BY username COLLATE NOCASE;
        """
    ).fetchall()
    conn.close()
    return [
        {**dict(r), **{k: bool(r[k]) for k in ("totp_enabled", "must_change_password", "disabled")}}
        for r in rows
    ]


def create_user(username: str, password_hash: str, salt: str, role: str) -> int:
    """New accounts must replace the password chosen by the administrator at first sign-in."""
    conn = get_db_connection()
    try:
        with conn:
            return conn.execute(
                """
                INSERT INTO users (username, password_hash, salt, role, must_change_password, created_at)
                VALUES (?, ?, ?, ?, 1, ?);
                """,
                (username, password_hash, salt, role, datetime.now(timezone.utc).isoformat()),
            ).lastrowid
    finally:
        conn.close()


def _update_user(where: str, key: Any, assignments: str, params: tuple = ()) -> bool:
    conn = get_db_connection()
    with conn:
        updated = conn.execute(f"UPDATE users SET {assignments} WHERE {where} = ?;", (*params, key)).rowcount > 0
    conn.close()
    return updated


def update_user_password(username: str, password_hash: str, salt: str, must_change: bool = False) -> bool:
    """Changing the password also ends every open session of the account (token_version)."""
    return _update_user(
        "username", username,
        "password_hash = ?, salt = ?, must_change_password = ?, token_version = token_version + 1",
        (password_hash, salt, int(must_change)),
    )


def upgrade_password_hash(username: str, password_hash: str, salt: str) -> bool:
    """Same password, stronger work factor: sessions stay valid."""
    return _update_user("username", username, "password_hash = ?, salt = ?", (password_hash, salt))


def set_user_role(user_id: int, role: str) -> bool:
    return _update_user("id", user_id, "role = ?, token_version = token_version + 1", (role,))


def set_user_disabled(user_id: int, disabled: bool) -> bool:
    return _update_user("id", user_id, "disabled = ?, token_version = token_version + 1", (int(disabled),))


def count_active_admins(exclude_id: Optional[int] = None) -> int:
    conn = get_db_connection()
    row = conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?;", (exclude_id or 0,)
    ).fetchone()
    conn.close()
    return row[0]


def delete_user(user_id: int) -> bool:
    conn = get_db_connection()
    with conn:
        deleted = conn.execute("DELETE FROM users WHERE id = ?;", (user_id,)).rowcount > 0
    conn.close()
    return deleted


def record_user_login(username: str) -> None:
    _update_user("username", username, "last_login = ?", (datetime.now(timezone.utc).isoformat(),))


def set_user_pending_totp(username: str, pending_secret: str) -> bool:
    return _update_user("username", username, "totp_pending_secret = ?", (seal_value(pending_secret),))


def enable_user_totp(username: str, totp_secret: str) -> bool:
    return _update_user(
        "username", username,
        "totp_secret = ?, totp_enabled = 1, totp_pending_secret = '', totp_last_step = 0",
        (seal_value(totp_secret),),
    )


def disable_user_totp(username: str) -> bool:
    return _update_user("username", username, "totp_secret = '', totp_enabled = 0, totp_pending_secret = ''")


def consume_totp_step(username: str, step: int) -> bool:
    """Atomically mark a TOTP step as used. False means that code (or a later one) already signed somebody in."""
    conn = get_db_connection()
    with conn:
        ok = conn.execute(
            "UPDATE users SET totp_last_step = ? WHERE username = ? AND totp_last_step < ?;", (step, username, step)
        ).rowcount > 0
    conn.close()
    return ok


def add_revoked_token(jti: str, expires_at: int) -> None:
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM revoked_tokens WHERE expires_at < ?;", (int(time.time()),))
        conn.execute("INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?);", (jti, expires_at))
    conn.close()


def is_token_revoked(jti: str) -> bool:
    conn = get_db_connection()
    row = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?;", (jti,)).fetchone()
    conn.close()
    return row is not None


# ==========================================
# AUDIT LOG
# ==========================================

_AUDIT_MAX_ROWS = 20_000


def add_audit_event(action: str, username: str = "", client_ip: str = "", detail: str = "", status: int = 0) -> None:
    conn = get_db_connection()
    with conn:
        cur = conn.execute(
            "INSERT INTO audit_log (created_at, username, client_ip, action, detail, status) VALUES (?, ?, ?, ?, ?, ?);",
            (datetime.now(timezone.utc).isoformat(), username[:120], client_ip[:64], action[:200], detail[:500], status),
        )
        if cur.lastrowid % 200 == 0:
            conn.execute("DELETE FROM audit_log WHERE id <= ?;", (cur.lastrowid - _AUDIT_MAX_ROWS,))
    conn.close()


def get_audit_log(limit: int = 200) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?;", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ==========================================
# REMOTE PROBE AGENT HELPERS
# ==========================================

def _is_agent_online(last_seen_iso: Optional[str]) -> bool:
    if not last_seen_iso:
        return False
    try:
        dt_str = last_seen_iso.replace("Z", "+00:00")
        dt = datetime.fromisoformat(dt_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        diff = (datetime.now(timezone.utc) - dt).total_seconds()
        return 0 <= diff <= 45
    except Exception:
        return False


def create_agent(org_id: int, name: str) -> Dict[str, Any]:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    token_prefix = token[:8]
    now_iso = datetime.now(timezone.utc).isoformat()

    conn = get_db_connection()
    with conn:
        cur = conn.execute("""
            INSERT INTO agents (org_id, name, token_hash, token_prefix, status, created_at, engines_json)
            VALUES (?, ?, ?, ?, 'offline', ?, '{}');
        """, (org_id, name, token_hash, token_prefix, now_iso))
        agent_id = cur.lastrowid
    conn.close()

    return {
        "id": agent_id,
        "org_id": org_id,
        "name": name,
        "token": token,
        "token_prefix": token_prefix,
        "status": "offline",
        "last_seen": None,
        "hostname": "",
        "ip_address": "",
        "os_info": "",
        "engines": {},
        "version": "1.0.0",
        "created_at": now_iso
    }


def get_agents(org_id: Optional[int] = None) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    if org_id:
        rows = conn.execute("""
            SELECT a.*, o.name as org_name
            FROM agents a
            JOIN organizations o ON a.org_id = o.id
            WHERE a.org_id = ?
            ORDER BY a.id DESC;
        """, (org_id,)).fetchall()
    else:
        rows = conn.execute("""
            SELECT a.*, o.name as org_name
            FROM agents a
            JOIN organizations o ON a.org_id = o.id
            ORDER BY a.id DESC;
        """).fetchall()
    conn.close()

    res = []
    for r in rows:
        item = dict(r)
        item.pop("token_hash", None)
        item["engines"] = json.loads(item.get("engines_json") or "{}")
        online = _is_agent_online(item.get("last_seen"))
        item["status"] = "online" if online else "offline"
        item["is_online"] = online
        res.append(item)
    return res


def get_agent_by_id(agent_id: int) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute("""
        SELECT a.*, o.name as org_name
        FROM agents a
        JOIN organizations o ON a.org_id = o.id
        WHERE a.id = ?;
    """, (agent_id,)).fetchone()
    conn.close()
    if not row:
        return None

    item = dict(row)
    item.pop("token_hash", None)
    item["engines"] = json.loads(item.get("engines_json") or "{}")
    online = _is_agent_online(item.get("last_seen"))
    item["status"] = "online" if online else "offline"
    item["is_online"] = online
    return item


def get_agent_by_token(token: str) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn = get_db_connection()
    row = conn.execute("""
        SELECT a.*, o.name as org_name
        FROM agents a
        JOIN organizations o ON a.org_id = o.id
        WHERE a.token_hash = ?;
    """, (token_hash,)).fetchone()
    conn.close()
    if not row:
        return None

    item = dict(row)
    item.pop("token_hash", None)
    item["engines"] = json.loads(item.get("engines_json") or "{}")
    online = _is_agent_online(item.get("last_seen"))
    item["status"] = "online" if online else "offline"
    item["is_online"] = online
    return item


def delete_agent(agent_id: int) -> bool:
    conn = get_db_connection()
    with conn:
        cur = conn.execute("DELETE FROM agents WHERE id = ?;", (agent_id,))
        deleted = cur.rowcount > 0
    conn.close()
    return deleted


def update_agent_heartbeat(
    agent_id: int,
    hostname: str = "",
    ip_address: str = "",
    os_info: str = "",
    engines: Optional[Dict[str, Any]] = None,
    version: str = "1.0.0"
) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    with conn:
        conn.execute("""
            UPDATE agents SET
                last_seen = ?,
                status = 'online',
                hostname = COALESCE(NULLIF(?, ''), hostname),
                ip_address = COALESCE(NULLIF(?, ''), ip_address),
                os_info = COALESCE(NULLIF(?, ''), os_info),
                engines_json = ?,
                version = COALESCE(NULLIF(?, ''), version)
            WHERE id = ?;
        """, (
            now_iso,
            hostname or "",
            ip_address or "",
            os_info or "",
            json.dumps(engines or {}),
            version or "1.0.0",
            agent_id
        ))
    conn.close()


def rotate_agent_token(agent_id: int) -> Optional[Dict[str, Any]]:
    """Generate a fresh probe token for an existing agent so installers always embed a valid key."""
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    token_prefix = token[:8]

    conn = get_db_connection()
    with conn:
        cur = conn.execute(
            "UPDATE agents SET token_hash = ?, token_prefix = ? WHERE id = ?;",
            (token_hash, token_prefix, agent_id),
        )
        updated = cur.rowcount > 0
    conn.close()
    if not updated:
        return None
    agent = get_agent_by_id(agent_id)
    if agent:
        agent["token"] = token
    return agent


# ==========================================
# AI PURPLE ANALYST REPORTS HELPERS
# ==========================================

def create_ai_report(
    report_id: str,
    org_id: int,
    mode: str,
    scope_type: str,
    title: str,
    model_used: str,
    locale: str,
    prompt: str,
    content_md: str,
    scan_id: Optional[int] = None,
) -> Dict[str, Any]:
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    with conn:
        conn.execute("""
            INSERT INTO ai_reports (
                id, scan_id, org_id, mode, scope_type, title, model_used, locale, prompt, content_md, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """, (
            report_id,
            scan_id,
            org_id,
            mode,
            scope_type or "global",
            title,
            model_used or "local",
            locale or "en",
            prompt or "",
            content_md,
            now_iso,
        ))
    conn.close()
    return {
        "id": report_id,
        "scan_id": scan_id,
        "org_id": org_id,
        "mode": mode,
        "scope_type": scope_type or "global",
        "title": title,
        "model_used": model_used or "local",
        "locale": locale or "en",
        "prompt": prompt or "",
        "content_md": content_md,
        "created_at": now_iso,
    }


def get_ai_reports(org_id: Optional[int] = None) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    base_sql = """
        SELECT ar.*, o.name AS org_name, s.name AS scan_name
        FROM ai_reports ar
        LEFT JOIN organizations o ON ar.org_id = o.id
        LEFT JOIN scans s ON ar.scan_id = s.id
    """
    if org_id:
        rows = conn.execute(base_sql + " WHERE ar.org_id = ? ORDER BY ar.created_at DESC;", (org_id,)).fetchall()
    else:
        rows = conn.execute(base_sql + " ORDER BY ar.created_at DESC;").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_ai_report_by_id(report_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute("""
        SELECT ar.*, o.name AS org_name, s.name AS scan_name
        FROM ai_reports ar
        LEFT JOIN organizations o ON ar.org_id = o.id
        LEFT JOIN scans s ON ar.scan_id = s.id
        WHERE ar.id = ?;
    """, (report_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def delete_ai_report(report_id: str) -> bool:
    conn = get_db_connection()
    with conn:
        cur = conn.execute("DELETE FROM ai_reports WHERE id = ?;", (report_id,))
        deleted = cur.rowcount > 0
    conn.close()
    return deleted


