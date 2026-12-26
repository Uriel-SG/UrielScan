"""Regression tests for the v1.1 security review: each one fails on the 1.0 code."""
import hashlib
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from backend import auth, database as db, notifier, scheduler, security
from backend.main import app

db.init_db()
http = TestClient(app)
STRONG = "correct-horse-battery-9"


@pytest.fixture(autouse=True)
def _clean_limits():
    auth.reset_rate_limits()


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def login(username="admin", password="admin", **kw):
    return http.post("/api/auth/login", json={"username": username, "password": password}, **kw)


@pytest.fixture(scope="module")
def admin():
    auth.reset_rate_limits()
    return bearer(login().json()["token"])


@pytest.fixture()
def org(admin):
    oid = http.post("/api/organizations", json={"name": "Hardening Org"}, headers=admin).json()["id"]
    yield oid
    http.delete(f"/api/organizations/{oid}", headers=admin)


def make_user(admin, name, role):
    r = http.post("/api/users", json={"username": name, "password": STRONG, "role": role}, headers=admin)
    assert r.status_code == 201, r.text
    first = login(name, STRONG).json()
    changed = http.post("/api/auth/change-password", headers=bearer(first["token"]),
                        json={"current_password": STRONG, "new_password": STRONG + "x"})
    assert changed.status_code == 200, changed.text
    return r.json()["id"], bearer(changed.json()["token"])


def execute(sql, params=()):
    conn = db.get_db_connection()
    with conn:
        conn.execute(sql, params)
    conn.close()


def stored_value(sql, params=()):
    conn = sqlite3.connect(db.DB_PATH)
    try:
        return conn.execute(sql, params).fetchone()[0]
    finally:
        conn.close()


def add_scan(org_id, findings=(), status="completed", targets="10.0.0.1", agent_id=None):
    conn = db.get_db_connection()
    with conn:
        sid = conn.execute(
            "INSERT INTO scans (org_id, name, targets, engines_json, status, started_at, agent_id) "
            "VALUES (?, 's', ?, '[\"native\"]', ?, '2026-01-01T00:00:00+00:00', ?);",
            (org_id, targets, status, agent_id),
        ).lastrowid
        db.insert_findings(conn, sid, org_id, findings)
    conn.close()
    return sid


F1 = {"host": "10.0.0.1", "port": 80, "title": "Missing headers (3 assenti)", "severity": "low", "cvss": 3.1}
F2 = {"host": "10.0.0.1", "port": 6379, "title": "Redis open", "severity": "critical", "cvss": 9.8}


# ---------------------------------------------------------------- identifiers

@pytest.mark.parametrize("bad", ["abc", "-5", "1;2", "1.5", "0x1"])
def test_unreadable_ids_never_hit_another_record(admin, org, bad):
    for method, path in (("DELETE", "/api/organizations/"), ("GET", "/api/scans/"), ("DELETE", "/api/schedules/"), ("DELETE", "/api/agents/")):
        assert http.request(method, path + bad, headers=admin).status_code == 422, (method, path)
    assert http.get(f"/api/organizations/org-{org}", headers=admin).json()["id"] == org


def test_unknown_organization_is_refused(admin):
    body = {"org_id": 999999, "name": "x", "targets": "127.0.0.1", "engines": ["native"]}
    assert http.post("/api/scans", json=body, headers=admin).status_code == 400
    assert http.post("/api/schedules", json={**body, "frequency": "daily"}, headers=admin).status_code == 400
    assert http.post("/api/ai/analyze", json={"scan_id": 999999}, headers=admin).status_code == 404


# ---------------------------------------------------------------- sessions and login

def test_password_change_ends_other_sessions_and_forced_change_is_enforced(admin):
    http.post("/api/users", json={"username": "anna", "password": STRONG, "role": "analyst"}, headers=admin)
    a, b = login("anna", STRONG).json(), login("anna", STRONG).json()
    assert a["user"]["must_change_password"] is True
    blocked = http.get("/api/scans", headers=bearer(a["token"]))
    assert blocked.status_code == 403 and blocked.json()["detail"] == "password_change_required"
    change = {"current_password": STRONG, "new_password": "short"}
    assert http.post("/api/auth/change-password", json=change, headers=bearer(a["token"])).status_code == 400
    change["new_password"] = "another-Long-one-7"
    new = http.post("/api/auth/change-password", json=change, headers=bearer(a["token"])).json()
    assert http.get("/api/scans", headers=bearer(new["token"])).status_code == 200
    for old in (a, b):
        assert http.get("/api/auth/me", headers=bearer(old["token"])).status_code == 401


def test_default_password_is_useless_from_the_network(admin):
    execute("UPDATE users SET must_change_password = 1 WHERE username = 'admin';")
    try:
        assert login().status_code == 403
        assert http.get("/api/system/status").json() == {"status": "healthy", "setup_hint": False}
        local = TestClient(app, client=("127.0.0.1", 5000))
        assert local.get("/api/system/status").json()["setup_hint"] is True
        body = {"username": "admin", "password": "admin"}
        assert local.post("/api/auth/login", json=body).status_code == 200
        for header in ("cf-connecting-ip", "x-forwarded-for", "forwarded"):
            assert local.post("/api/auth/login", json=body, headers={header: "127.0.0.1"}).status_code == 403
    finally:
        execute("UPDATE users SET must_change_password = 0 WHERE username = 'admin';")


def test_factory_password_of_an_old_database_is_flagged(admin):
    row = db.get_user_by_username("admin")
    try:
        for password, flagged in (("admin", 1), ("chosen-by-the-owner", 0)):
            legacy = hashlib.pbkdf2_hmac("sha256", password.encode(), b"salt", 100_000).hex()
            assert auth.verify_password(password, "salt", legacy)
            execute("UPDATE users SET password_hash = ?, salt = 'salt', must_change_password = 0 WHERE username = 'admin';", (legacy,))
            db.init_db()
            assert db.get_user_by_username("admin")["must_change_password"] == flagged
    finally:
        execute("UPDATE users SET password_hash = ?, salt = ?, must_change_password = 0 WHERE username = 'admin';",
                (row["password_hash"], row["salt"]))


def test_totp_is_rate_limited_and_single_use(admin):
    uid, _ = make_user(admin, "bruno", "analyst")
    secret = auth.generate_totp_secret()
    db.enable_user_totp("bruno", secret)
    raw = stored_value("SELECT totp_secret FROM users WHERE id = ?", (uid,))
    assert raw.startswith("enc:") and secret not in raw

    def temp_token():
        return login("bruno", STRONG + "x").json()["temp_token"]

    def verify(token, code):
        return http.post("/api/auth/verify-2fa", json={"temp_token": token, "code": code})

    code = auth.generate_totp_code(secret)
    first = verify(temp_token(), code)
    assert first.status_code == 200
    assert http.post("/api/auth/2fa/setup", headers=bearer(first.json()["token"])).status_code == 409
    token = temp_token()
    assert verify(token, code).status_code == 401, "replay"
    assert 429 in [verify(token, "000000").status_code for _ in range(8)]
    assert verify(temp_token(), "000000").status_code == 429, "a new token does not reset the limit"


def test_login_limits_per_client_and_legacy_hash_upgrade(admin):
    make_user(admin, "carla", "viewer")
    assert [login("carla", "nope").status_code for _ in range(6)][-1] == 429
    auth.reset_rate_limits()
    salt = "ab" * 16
    db.upgrade_password_hash("carla", auth._pbkdf2(STRONG, salt, 100_000), salt)
    assert login("carla", STRONG).status_code == 200
    assert db.get_user_by_username("carla")["password_hash"].startswith("pbkdf2_sha256$600000$")


# ---------------------------------------------------------------- roles, users, audit

def test_roles_and_user_management(admin, org):
    _, viewer = make_user(admin, "vera", "viewer")
    aid, analyst = make_user(admin, "aldo", "analyst")
    sid = add_scan(org, [F1])
    fid = http.get(f"/api/scans/{sid}/findings", headers=viewer).json()[0]["id"]
    assert http.patch(f"/api/findings/{fid}", json={"status": "resolved"}, headers=viewer).status_code == 403
    assert http.patch(f"/api/findings/{fid}", json={"status": "resolved"}, headers=analyst).status_code == 200
    for method, path in (("GET", "/api/users"), ("GET", "/api/audit-log"), ("PUT", "/api/settings"), ("POST", "/api/system/reset-data"),
                         ("POST", "/api/agents"), ("DELETE", f"/api/organizations/{org}"), ("POST", "/api/system/install-nmap")):
        assert http.request(method, path, json={}, headers=analyst).status_code == 403, path

    me = next(u for u in http.get("/api/users", headers=admin).json() if u["username"] == "admin")
    assert "password_hash" not in me and "totp_secret" not in me
    assert http.patch(f"/api/users/{me['id']}", json={"role": "viewer"}, headers=admin).status_code == 409
    assert http.patch(f"/api/users/{aid}", json={"disabled": True}, headers=admin).json()["disabled"] is True
    assert http.get("/api/scans", headers=analyst).status_code == 401
    assert login("aldo", STRONG + "x").status_code == 401
    events = http.get("/api/audit-log", headers=admin).json()
    assert any(e["action"] == f"PATCH /api/users/{aid}" and e["username"] == "admin" for e in events)
    assert any(e["action"] == "login_failed" for e in events)


# ---------------------------------------------------------------- HTTP surface

def test_public_surface_and_headers():
    status = http.get("/api/system/status")
    assert set(status.json()) == {"status", "setup_hint"}
    assert http.get("/openapi.json").headers["content-type"].startswith("text/html")  # the SPA page, not the schema
    assert "script-src 'self'" in http.get("/").headers["content-security-policy"]
    assert status.headers["cache-control"] == "no-store"


def test_request_bodies_are_bounded():
    def chunks():
        for _ in range(20):
            yield b"y" * 2048

    for content in (b"x" * (20 * 1024), chunks()):
        r = http.post("/api/auth/login", content=content, headers={"content-type": "application/json"})
        assert r.status_code == 413


def test_secrets_stay_on_the_server(admin, org, monkeypatch):
    monkeypatch.setattr("backend.main.start_scan_in_background", lambda sid: None)
    r = http.post("/api/scans", headers=admin, json={
        "org_id": org, "name": "p", "targets": "10.0.0.1", "engines": ["native"], "proxy_url": "socks5h://user:hunter2@10.9.9.9:1080",
        "config": {"internal_ad_config": {"username": "u", "password": "S3cretAD!"}},
    })
    assert r.status_code == 201, r.text
    assert "hunter2" not in r.text and "S3cretAD" not in r.text
    assert "hunter2" not in http.get("/api/scans", headers=admin).text
    config = stored_value("SELECT config_json FROM scans WHERE id = ?", (r.json()["id"],))
    assert "hunter2" not in config and "S3cretAD" not in config

    http.put("/api/settings", json={"ai_provider": "openai", "ai_api_key": "sk-test-abcdef-1234"}, headers=admin)
    assert "sk-test" not in stored_value("SELECT value FROM settings WHERE key='ai_api_key'")
    assert http.post("/api/ai/test", json={"provider": "openai", "base_url": "https://evil.example/v1"}, headers=admin).status_code == 400
    assert http.put("/api/settings", json={"ai_base_url": "https://evil.example/v1"}, headers=admin).status_code == 400
    http.delete("/api/settings/ai-api-key", headers=admin)


def test_invalid_targets_are_refused(admin, org):
    for targets in ("-oN/etc/passwd", "10.0.0.1, $(id)", "ftp://x"):
        assert http.post("/api/scans", json={"org_id": org, "name": "x", "targets": targets}, headers=admin).status_code == 400


# ---------------------------------------------------------------- scheduler

def test_bad_schedule_is_refused_and_never_blocks_startup(admin, org):
    base = {"org_id": org, "name": "n", "targets": "127.0.0.1"}
    for extra in ({"frequency": "cron", "cron_expr": "99 2 * * *"}, {"frequency": "daily", "time_of_day": "25:00"},
                  {"frequency": "weekly", "day_of_week": "funday"}, {"frequency": "yearly"}):
        assert http.post("/api/schedules", json={**base, **extra}, headers=admin).status_code == 400, extra
    execute("INSERT INTO schedules (org_id, name, targets, frequency, cron_expr, created_at) VALUES (?, 'bad', 'x', 'cron', '99 2 * * *', '');", (org,))
    scheduler.reload_schedules()


@pytest.mark.parametrize("expr,days", [
    ("1", "mon"), ("1-5", "mon,tue,wed,thu,fri"), ("0", "sun"), ("7", "sun"), ("5-7", "sun,fri,sat"), ("*/2", "sun,tue,thu,sat"), ("*", "*"),
])
def test_cron_weekdays_follow_posix(expr, days):
    assert scheduler._posix_dow_to_names(expr) == days


def test_hourly_is_hourly():
    from datetime import datetime, timedelta, timezone
    trigger = scheduler.build_trigger({"frequency": "hourly", "time_of_day": "02:15"})
    first = trigger.get_next_fire_time(None, datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert trigger.get_next_fire_time(first, first + timedelta(seconds=1)) - first == timedelta(hours=1)


# ---------------------------------------------------------------- findings: identity, triage, diff, export

def test_triage_survives_rescan_and_diff(admin, org):
    first = add_scan(org, [F1, F2])
    ids = {f["title"]: f["id"] for f in db.get_findings_for_scan(first)}
    db.update_finding_status(ids[F1["title"]], "false_positive")
    db.update_finding_status(ids[F2["title"]], "resolved")
    renamed = {**F1, "title": "Missing headers (4 assenti)"}
    second = add_scan(org, [renamed, F2, {"host": "10.0.0.1", "port": 22, "title": "SSH", "severity": "info"}])
    state = {f["title"]: f["status"] for f in db.get_findings_for_scan(second)}
    assert state == {renamed["title"]: "false_positive", "Redis open": "open", "SSH": "open"}

    diff = http.get(f"/api/scans/{second}/diff", headers=admin).json()
    assert diff["base_scan_id"] == first
    assert [f["title"] for f in diff["new"]] == ["SSH"] and diff["resolved"] == [] and len(diff["persisting"]) == 2
    back = http.get(f"/api/scans/{first}/diff?base={second}", headers=admin).json()
    assert [f["title"] for f in back["resolved"]] == ["SSH"]
    assert http.get(f"/api/scans/{first}/diff", headers=admin).json()["base_scan_id"] is None


def test_json_and_sarif_exports(admin, org):
    sid = add_scan(org, [F1, F2])
    data = http.get(f"/api/scans/{sid}/export?format=json", headers=admin).json()
    assert len(data["findings"]) == 2 and data["scans"][0]["organization"] == "Hardening Org"
    sarif = http.get(f"/api/scans/{sid}/export?format=sarif", headers=admin).json()
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and [r["level"] for r in run["results"]] == ["error", "note"]
    assert {r["ruleId"] for r in run["results"]} <= {r["id"] for r in run["tool"]["driver"]["rules"]}


def test_malformed_findings_are_normalized(org):
    sid = add_scan(org, [
        {"host": None, "port": "eighty", "severity": "SUPER", "cvss": "n/a", "cve_ids": ["CVE-2024-1234", "CVE-2024-9999"], "title": "x"},
        {"title": "y", "cvss": 99, "port": 70000, "severity": "HIGH"},
    ])
    a, b = sorted(db.get_findings_for_scan(sid), key=lambda f: f["title"])
    assert (a["port"], a["severity"], a["cvss"], a["cve_ids"]) == (None, "info", 0.0, "CVE-2024-1234, CVE-2024-9999")
    assert (b["port"], b["severity"], b["cvss"]) == (None, "high", 10.0)


# ---------------------------------------------------------------- reports

def test_report_escapes_title_and_honours_options(admin, org):
    sid = add_scan(org, [{**F2, "evidence": "TOP-SECRET-EVIDENCE"}])
    hosts = [{"ip": "10.0.0.77", "hostname": "h", "ports": [{"port": p, "protocol": "tcp"} for p in range(1, 6000)]}]
    summary = {"engine_status": {"nmap": {"status": "failed", "reason": "timeout <b>"}}, "incomplete": True}
    execute("UPDATE scans SET hosts_json = ?, summary_json = ? WHERE id = ?;", (json.dumps(hosts), json.dumps(summary), sid))
    body = {"scan_id": sid, "format": "html", "report_title": "</title><script>alert(1)</script>", "include_evidence": False,
            "include_host_topology": False, "executive_notes": "NOTE-FOR-CEO", "lang": "en"}
    html = http.post("/api/reports/export", json=body, headers=admin).text
    assert "<script>" not in html and "TOP-SECRET-EVIDENCE" not in html and "10.0.0.77" not in html
    assert "NOTE-FOR-CEO" in html and "incomplete scan" in html and "timeout &lt;b&gt;" in html
    for fmt, magic in (("pdf", b"%PDF"), ("docx", b"PK")):
        r = http.post("/api/reports/export", json={"scan_id": sid, "format": fmt}, headers=admin)
        assert r.status_code == 200 and r.content.startswith(magic)


def test_deleting_a_scan_removes_its_files(admin, org):
    sid = add_scan(org, [F1])
    rid = http.post("/api/reports/export", json={"scan_id": sid, "format": "html"}, headers=admin).headers["x-report-id"]
    path = db.REPORTS_DIR / f"{rid}.html"
    assert path.is_file()
    assert http.delete(f"/api/scans/{sid}", headers=admin).status_code == 200
    assert not path.exists()


# ---------------------------------------------------------------- recovery, probes, notifications

def test_interrupted_scans_are_recovered(org):
    local = add_scan(org, status="running")
    ghost = add_scan(org, status="running", agent_id=987654)
    assert db.recover_interrupted_scans() >= 1
    assert db.get_scan_by_id(local)["status"] == "failed" and db.get_scan_by_id(ghost)["status"] == "running"
    db.fail_orphaned_probe_scans()
    assert db.get_scan_by_id(ghost)["status"] == "failed"


def test_probe_results(admin, org):
    agent = http.post("/api/agents", json={"org_id": org, "name": "p1"}, headers=admin).json()
    tok = {"X-Agent-Token": agent["token"]}
    body = {"org_id": org, "name": "r", "targets": "10.0.0.1", "engines": ["native"], "agent_id": agent["id"]}
    assert http.post("/api/scans", json={**body, "engines": ["netexec"]}, headers=admin).status_code == 400
    sid = http.post("/api/scans", json=body, headers=admin).json()["id"]
    assert http.get("/api/agent/jobs/next", headers=tok).json()["job"]["id"] == sid
    log1, log2 = {"time": "1", "level": "INFO", "msg": "a"}, {"time": "2", "level": "INFO", "msg": "b"}
    http.post(f"/api/agent/jobs/{sid}/progress", json={"progress": 10, "logs": [log1]}, headers=tok)
    http.post(f"/api/agent/jobs/{sid}/progress", json={"progress": 20, "logs": [log1, log2]}, headers=tok)
    assert db.get_scan_by_id(sid)["logs"] == [log1, log2]
    r = http.post(f"/api/agent/jobs/{sid}/results", headers=tok, json={
        "status": "failed", "error": "boom", "findings": [F2, {"title": "z", "cvss": "bad", "port": "x"}],
        "engine_status": {"native": {"status": "partial", "reason": "r"}}})
    assert r.status_code == 200, r.text
    scan = db.get_scan_by_id(sid)
    assert scan["status"] == "failed" and scan["summary"]["risk_score"] > 0 and scan["summary"]["incomplete"] is True
    assert http.post(f"/api/agent/jobs/{sid}/results", headers=tok, json={}).status_code == 409

    sid = http.post("/api/scans", json=body, headers=admin).json()["id"]
    http.get("/api/agent/jobs/next", headers=tok)
    http.post(f"/api/scans/{sid}/stop", headers=admin)
    assert http.post(f"/api/agent/jobs/{sid}/progress", json={"progress": 30}, headers=tok).json()["stop"] is True
    http.post(f"/api/agent/jobs/{sid}/results", headers=tok, json={"findings": [F2]})
    assert db.get_scan_by_id(sid)["status"] == "stopped"

    link = f"/api/agents/{agent['id']}/installer-link"
    keyed = {"platform": "linux_sh", "token": agent["token"]}
    assert http.post(link, json={"platform": "linux_sh"}, headers=admin).status_code == 409
    assert http.post(link, json={**keyed, "server_url": 'https://x";id;"'}, headers=admin).status_code == 400
    ok = http.post(link, json={**keyed, "server_url": "https://x.example"}, headers=admin).json()
    assert "/tmp/" not in ok["silent_command"] and "mktemp" in ok["silent_command"]
    assert http.post("/api/agent/heartbeat", json={}, headers=tok).status_code == 200, "the key must survive"


@pytest.mark.parametrize("url", ["http://hooks.example/x", "https://127.0.0.1/x", "https://169.254.169.254/latest", "https://[::1]/", "file:///etc/passwd"])
def test_webhook_url_restrictions(url):
    with pytest.raises(ValueError):
        notifier.validate_webhook_url(url)


def test_notification_only_for_new_relevant_findings(org, monkeypatch):
    sent = []
    monkeypatch.setattr(notifier, "send_webhook", lambda url, payload: sent.append(payload))
    db.update_settings({"notify_webhook_url": "https://hooks.example/x", "notify_min_severity": "high"})
    try:
        target = "10.7.7.7"
        notifier._notify(add_scan(org, [F1], targets=target))
        assert sent == []
        notifier._notify(add_scan(org, [F1, F2], targets=target))
        assert [f["title"] for f in sent[-1]["findings"]] == ["Redis open"]
        notifier._notify(add_scan(org, [F1, F2], targets=target))
        assert len(sent) == 1
    finally:
        db.update_settings({"notify_webhook_url": ""})


def test_demo_data_is_harmless(admin):
    db.update_settings({"scanner_company_name": "My Company", "ai_api_key": "sk-keep-me-123456"})
    db.seed_demo_data()
    settings = db.get_settings()
    assert settings["scanner_company_name"] == "My Company" and settings["ai_api_key"] == "sk-keep-me-123456"
    conn = db.get_db_connection()
    demo = conn.execute("SELECT enabled FROM schedules WHERE name != 'bad';").fetchall()
    conn.close()
    assert demo and all(not r["enabled"] for r in demo)
    db.update_settings({"ai_api_key": ""})


def test_body_limits_and_role_table():
    assert security.max_body_size("/api/auth/login") < security.max_body_size("/api/scans")
    assert security.is_allowed("viewer", "GET", "/api/scans") and not security.is_allowed("viewer", "POST", "/api/scans")
    assert security.is_allowed("viewer", "POST", "/api/auth/change-password")
    assert not security.is_allowed("analyst", "GET", "/api/users") and not security.is_allowed("unknown", "POST", "/api/scans")
