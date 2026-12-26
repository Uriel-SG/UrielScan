"""Local engines and orchestrator. Offline: every server used here is started by the test on 127.0.0.1."""
import asyncio
import datetime as dt
import hashlib
import http.server
import io
import json
import socketserver
import ssl
import tarfile
import threading
import xml.etree.ElementTree as ET

import pytest

from backend import database
from backend.crypto import seal_value
from backend.scanners import (
    archive_utils, nat_guard, native_engine, nmap_engine, nuclei_engine, orchestrator, tor_engine, zap_engine,
)
from backend.scanners.common import EngineStatus, ProcResult
from backend.scanners.deduplicator import consolidate_findings

database.init_db()


# ---------------------------------------------------------------- helpers

class _QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *args):
        pass


def _serve(handler, tls=None):
    server = _QuietServer(("127.0.0.1", 0), handler)
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _site(routes, default=(404, {}, b"no")):
    """HTTP server from {path: (status, headers, body)}; a route may be a function of the request."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            route = routes.get(self.path.split("?")[0], default)
            status, headers, body = route(self) if callable(route) else route
            self.send_response(status)
            for key, value in {"Content-Length": str(len(body)), **headers}.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        do_HEAD = do_GET

        def log_message(self, *args):
            pass

    server = _serve(Handler)
    return server, f"http://127.0.0.1:{server.server_port}", seen


def _tcp(reply):
    """Raw TCP service: reply(data) -> bytes."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                while data := self.request.recv(4096):
                    self.request.sendall(reply(data))
            except OSError:
                pass

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _f(**kw):
    return {"host": "h.test", "port": 443, "protocol": "tcp", "service": "https", "severity": "medium", "cvss": 5.0,
            "cve_ids": "", "cwe_id": "", "source_engine": "native_web", "evidence": "", "description": "", **kw}


# ---------------------------------------------------------------- downloads and archives

def _tar(path, entries):
    with tarfile.open(path, "w:gz") as tf:
        for name, kind, value in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(value)
                tf.addfile(info, io.BytesIO(value))
            else:
                info.type, info.linkname = (tarfile.SYMTYPE if kind == "sym" else tarfile.LNKTYPE), value
                tf.addfile(info)


@pytest.mark.parametrize("entries", [
    [("x", "sym", "."), ("y", "sym", "x/.."), ("y/evil", "file", b"1")],
    [("a", "sym", "../../etc"), ("a/evil", "file", b"1")],
    [("/abs", "file", b"1")],
    [("d/h", "hard", "../../outside")],
])
def test_tar_escapes_blocked(tmp_path, entries):
    _tar(tmp_path / "t.tgz", entries)
    with pytest.raises(ValueError):
        archive_utils.safe_extract_tar(tmp_path / "t.tgz", tmp_path / "out")


def test_download_refused_on_digest_mismatch(tmp_path):
    server, url, _ = _site({"/f": (200, {}, b"payload")})
    try:
        dest = tmp_path / "f.bin"
        with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
            asyncio.run(archive_utils.stream_download(url + "/f", dest, expected_sha256="0" * 64))
        assert list(tmp_path.iterdir()) == []
        asyncio.run(archive_utils.stream_download(url + "/f", dest, expected_sha256=hashlib.sha256(b"payload").hexdigest()))
        assert dest.read_bytes() == b"payload"
    finally:
        server.shutdown()
    with pytest.raises(RuntimeError):
        archive_utils.github_asset_sha256({"name": "x.zip"})


def test_version_probe_cached_until_binary_changes(tmp_path):
    binary, calls = tmp_path / "tool", []
    binary.write_bytes(b"1")

    def probe():
        return archive_utils.cached_probe("t", str(binary), lambda: calls.append(1) or f"v{len(calls)}")

    assert (probe(), probe()) == ("v1", "v1")
    binary.write_bytes(b"22")
    assert probe() == "v2"


# ---------------------------------------------------------------- deduplication

def test_dedup_does_not_confuse_similar_cwes_and_cves():
    out = consolidate_findings([
        _f(title="Hard-coded password", cwe_id="CWE-798"),
        _f(title="Reflected XSS", cwe_id="CWE-79"),
        _f(title="Old library", cve_ids="CVE-2020-1111", description="similar to CVE-2021-2222"),
        _f(title="Other library", cve_ids="CVE-2021-2222"),
    ])
    assert len(out) == 4


def test_dedup_keeps_different_injection_points_and_merges_aliases():
    out = consolidate_findings([
        _f(title="SQL Injection", cwe_id="CWE-89", evidence="URL: https://h.test/a?x=1\nparam: x"),
        _f(title="SQL Injection", cwe_id="CWE-89", evidence="URL: https://h.test/b?y=1\nparam: y"),
    ])
    assert len(out) == 2
    out = consolidate_findings(
        [_f(host="192.0.2.5", title="Same", source_engine="nmap"), _f(title="Same")], aliases={"192.0.2.5": "h.test"})
    assert [f["host"] for f in out] == ["h.test"]
    assert consolidate_findings([_f(host="http://[bad", title="odd", cvss="n/a")])


# ---------------------------------------------------------------- NAT guard

def test_nat_guard_drops_nothing_without_outside_view():
    details = [{"target": "198.51.100.9", "host": "198.51.100.9", "resolved_ips": ["198.51.100.9"], "is_nat_loopback": True}]
    findings = [_f(host="198.51.100.9", port=p, title=f"t{p}", severity="critical") for p in (80, 6379)]
    unknown = {"ok": True, "known": False, "ports": []}
    _, kept, stats = nat_guard.filter_loopback_artifacts(details, [], findings, unknown, "198.51.100.9")
    assert stats["suppressed_findings"] == 0 and len(kept) == 3

    # With a record, only router ports are withheld, and the report lists them
    known = {"ok": True, "ports": [443]}
    _, kept, stats = nat_guard.filter_loopback_artifacts(details, [], findings, known, "198.51.100.9")
    assert {f["port"] for f in kept if f["source_engine"] != "nat_guard"} == {6379}
    assert "[CRITICAL] 198.51.100.9:80 t80" in next(f for f in kept if f["source_engine"] == "nat_guard")["evidence"]


def test_nat_guard_asks_nobody_for_lan_targets(monkeypatch):
    monkeypatch.setattr(nat_guard, "get_egress_public_ip", lambda *a, **k: pytest.fail("outside request"))
    assert nat_guard.check_targets_nat_loopback(["192.168.1.1", "127.0.0.1"])["has_nat_loopback"] is False


# ---------------------------------------------------------------- Nmap

def _script(xml):
    return nmap_engine.evaluate_nse_script("h", 443, "tcp", "http", ET.fromstring(xml))


def test_nse_output_is_not_judged_by_words():
    assert _script('<script id="http-vuln-x" output="NOT VULNERABLE: critical exploit"/>') == []
    assert _script('<script id="http-title" output="ERROR: Script execution failed"/>') == []
    assert _script('<script id="http-title" output="Title: VULNERABLE critical rce"/>')[0]["severity"] == "info"
    state = '<script id="smb-vuln-ms17-010" output="x"><table key="CVE-2017-0143"><elem key="state">{}</elem></table></script>'
    assert _script(state.format("NOT VULNERABLE")) == []
    assert _script(state.format("VULNERABLE"))[0]["severity"] in ("high", "critical")
    vulners = _script('<script id="vulners" output="cpe:/a:x:\n CVE-2021-1111 9.8 https://x\n CVE-2021-2222 4.3 https://x"/>')
    assert [(f["cve_ids"], f["severity"]) for f in vulners] == [("CVE-2021-1111", "critical"), ("CVE-2021-2222", "medium")]


def test_nmap_xml_salvaged_and_timeouts_not_called_closed():
    host = '<host{}><status state="up" reason="user-set"/><address addr="192.0.2.{}" addrtype="ipv4"/><ports>{}</ports></host>'
    port = '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>'
    hosts, findings = nmap_engine.parse_nmap_xml(
        "<nmaprun>" + host.format("", 1, port) + host.format(' timedout="true"', 2, "") + "<host><sta")
    assert [h["ip"] for h in hosts] == ["192.0.2.1", "192.0.2.2"]
    assert hosts[1]["incomplete"] and not hosts[1]["alive"]
    assert len(findings) == 1


def test_nmap_flags_ports_and_scripts(tmp_path):
    flags, dropped, embedded = nmap_engine._parse_flags(
        "nmap -sV -T4 --script=a,b -oX /etc/x --proxies h -iL /etc/passwd 1.2.3.4", False)
    assert flags == ["-sT", "-sV", "-T4"] and dropped == ["--proxies"] and embedded["--script"] == "a,b"
    assert nmap_engine._port_plan("22,80,8000-8010")[1] == 13
    with pytest.raises(ValueError):
        nmap_engine.parse_ports("80;90x")
    (tmp_path / "good.nse").write_text("")
    (tmp_path / "flood.nse").write_text("")
    (tmp_path / "script.db").write_text(
        'Entry { filename = "good.nse", categories = { "safe", } }\nEntry { filename = "flood.nse", categories = { "dos", } }\n')
    arg, dropped = nmap_engine._select_nse(["good", "flood", "missing", "vuln", "--x"], str(tmp_path))
    assert arg == "good,vuln and not (dos or brute or fuzzer)" and len(dropped) == 3


def test_nmap_never_runs_behind_a_proxy(monkeypatch):
    monkeypatch.setattr(nmap_engine, "detect_nmap", lambda: {"installed": True, "version": "7", "path": "nmap"})
    monkeypatch.setattr(nmap_engine, "run_process", lambda *a, **k: pytest.fail("process started"))
    status = EngineStatus()
    res = asyncio.run(nmap_engine.run_nmap_scan("example.com", proxy_url="socks5://127.0.0.1:1", status=status))
    assert res["skipped_for_proxy"] and status.status == "skipped"


@pytest.mark.parametrize("available", [True, False])
def test_raw_network_goes_to_nmap_only_when_the_service_has_it(monkeypatch, available):
    calls = []

    async def fake_run(args, **kw):
        calls.append((args, kw["raw_network"]))
        return ProcResult(returncode=0, stdout=b"<nmaprun></nmaprun>")

    monkeypatch.setattr(nmap_engine, "detect_nmap", lambda: {"installed": True, "version": "7", "path": "nmap"})
    monkeypatch.setattr(nmap_engine, "is_admin", lambda: False)
    monkeypatch.setattr(nmap_engine, "raw_network_available", lambda: available)
    monkeypatch.setattr(nmap_engine, "run_process", fake_run)
    asyncio.run(nmap_engine.run_nmap_scan("192.0.2.0/30", nmap_flags="-sS -O"))
    assert len(calls) == 2  # host discovery, then the scan
    for args, raw in calls:
        assert raw is available and ("--privileged" in args) is available
    assert ("-sS" in calls[1][0], "-O" in calls[1][0], "-sT" in calls[1][0]) == (available, available, not available)


# ---------------------------------------------------------------- Nuclei and ZAP

def test_nuclei_line_parsing():
    line = json.dumps({"template-id": "git-config", "host": "h.test", "matched-at": "https://h.test:8443/.git/config",
                       "info": {"name": "Git", "severity": "medium", "classification": {"cvss-score": None, "cve-id": None}}})
    f = nuclei_engine._parse_nuclei_line(line)
    assert (f["host"], f["port"], f["severity"]) == ("h.test", 8443, "medium")
    assert nuclei_engine._parse_nuclei_line("[INF] text") is None


def test_zap_baseline_plan_is_passive():
    base = zap_engine._zap_plan(["https://h.test/"], False, "/r")
    assert "activeScan" not in {j["type"] for j in base["jobs"]}
    spider = next(j for j in base["jobs"] if j["type"] == "spider")["parameters"]
    assert spider["postForm"] is False and spider["processForm"] is False
    assert "activeScan" in {j["type"] for j in zap_engine._zap_plan(["https://h.test/"], True, "/r")["jobs"]}


def test_zap_confidence_and_proxy(tmp_path):
    assert zap_engine._map_zap_risk("High", "Low", "SQL Injection")[0] == "medium"
    assert zap_engine.parse_zap_alerts([{"alert": "x", "risk": "High", "confidence": "False Positive", "url": "http://h/"}]) == []
    with pytest.raises(ValueError):  # unknown version: it could ignore the proxy settings
        zap_engine._zap_proxy_config("socks5://127.0.0.1:9050", tmp_path)
    (tmp_path / "zap-2.16.1.jar").write_text("")
    assert "socksProxy.dns=true" in zap_engine._zap_proxy_config("socks5h://127.0.0.1:9050", tmp_path)
    assert not zap_engine._in_scope("http://a.com.example.org/", "http://a.com/")


# ---------------------------------------------------------------- native engine

def test_native_net_reports_ports_and_open_redis(monkeypatch):
    redis = _tcp(lambda d: b"+PONG\r\n" if b"PING" in d else b"$20\r\nredis_version:7.2.1\r\n")
    port = redis.server_address[1]
    monkeypatch.setitem(native_engine._SERVICE_CHECKS, port, native_engine._check_redis)
    try:
        status = EngineStatus()
        hosts, findings = asyncio.run(native_engine.run_native_net_scan("127.0.0.1", ports=str(port), status=status))
    finally:
        redis.shutdown()
    assert [p["port"] for p in hosts[0]["ports"]] == [port] and status.status == "ok"
    merged = consolidate_findings(findings)
    assert len(merged) == 1 and merged[0]["severity"] == "critical" and "Senza Autenticazione" in merged[0]["title"]


def test_native_net_secured_service_is_not_flagged():
    redis = _tcp(lambda d: b"-NOAUTH Authentication required.\r\n")
    try:
        s = native_engine._Service("127.0.0.1", "127.0.0.1", redis.server_address[1], None)
        assert asyncio.run(native_engine._check_redis(s)) is None
        assert asyncio.run(native_engine._check_mongodb(s)) is None
    finally:
        redis.shutdown()


def test_native_net_through_proxy_never_connects_directly(monkeypatch):
    direct_calls, proxied_calls = [], []

    async def direct(*a, **k):
        direct_calls.append(a)
        raise ConnectionError("direct")

    async def proxied(host, *a, **k):
        proxied_calls.append(host)
        raise ConnectionError("closed")

    monkeypatch.setattr(native_engine.asyncio, "open_connection", direct)
    monkeypatch.setattr(native_engine, "open_proxied_connection", proxied)
    asyncio.run(native_engine.run_native_net_scan("192.0.2.0/28, example.com", ports=[80], proxy_url="socks5://127.0.0.1:1"))
    assert direct_calls == [] and {"192.0.2.1", "example.com"} <= set(proxied_calls)


def test_web_audit_sensitive_files_and_masking():
    server, url, _ = _site({
        "/": (200, {"Content-Type": "text/html", "Set-Cookie": "sessionid=1; Path=/insecure-httponly"}, b"<html>ok</html>"),
        "/.env": (200, {}, b"APP_ENV=prod\nDB_PASSWORD=hunter2\n"),
        "/.git/HEAD": (200, {}, b"ref: refs/heads/main\n"),
    })
    try:
        findings = asyncio.run(native_engine.run_native_web_scan(url))
    finally:
        server.shutdown()
    by_title = {f["title"]: f for f in findings}
    env = by_title["File di configurazione ambiente (.env) esposto"]
    assert "DB_PASSWORD" in env["evidence"] and "hunter2" not in env["evidence"]
    assert any(".git/HEAD" in t for t in by_title)
    assert "HttpOnly" in by_title["Flag di Sicurezza Incompleti per i Cookie"]["evidence"]


def test_web_audit_soft_404_and_selected_checks():
    body = b"DB_PASSWORD=x\nDisallow: /\nphpinfo() PHP Version\nCREATE TABLE x\n"
    server, url, seen = _site({}, default=(200, {"Content-Type": "text/html"}, body))
    try:
        assert asyncio.run(native_engine.run_native_web_scan(url, web_checks=["sensitive_files"])) == []
        assert len(seen) > 20
        seen.clear()
        status = EngineStatus()
        assert asyncio.run(native_engine.run_native_web_scan(url, web_checks=[], status=status)) == []
        assert seen == [] and status.status == "ok"
    finally:
        server.shutdown()


def test_web_audit_does_not_follow_redirects_elsewhere():
    internal, internal_url, hits = _site({"/": (200, {}, b"secret")})
    server, url, _ = _site({"/": (302, {"Location": internal_url.replace("127.0.0.1", "localhost")}, b"")})
    try:
        asyncio.run(native_engine.run_native_web_scan(url))
    finally:
        server.shutdown()
        internal.shutdown()
    assert hits == []


def test_cors_and_injection_probes():
    def page(req):
        headers = {"Content-Type": "text/html", "Access-Control-Allow-Origin": req.headers.get("Origin", ""),
                   "Access-Control-Allow-Credentials": "true"}
        if req.path.partition("?")[2].count("%27") == 1:
            return 200, headers, b"You have an error in your SQL syntax"
        return 200, headers, b"<a href='/item?id=1'>x</a><a href='/logout?all=1'>o</a>"

    server, url, seen = _site({"/": page, "/item": page})
    try:
        passive = {f["title"] for f in asyncio.run(native_engine.run_native_web_scan(url))}
        assert "CORS Arbitrary Origin Reflection con Credenziali" in passive
        assert not any("SQL" in t for t in passive) and not any("/item" in p for p in seen)
        active = asyncio.run(native_engine.run_native_web_scan(url, web_checks=["sqli_probe"]))
    finally:
        server.shutdown()
    assert [f["cwe_id"] for f in active] == ["CWE-89"]
    assert not any("logout" in p for p in seen)


def test_web_discovery_uses_any_open_port():
    server, _, _ = _site({"/": (200, {}, b"hi")})
    raw = _tcp(lambda d: b"nope\r\n")
    ports = [server.server_port, raw.server_address[1]]
    hosts = [{"ip": "127.0.0.1", "hostname": "127.0.0.1", "ports": [{"port": p, "protocol": "tcp", "state": "open"} for p in ports]}]
    try:
        urls, omitted = asyncio.run(native_engine.discover_web_urls("127.0.0.1", hosts))
    finally:
        server.shutdown()
        raw.shutdown()
    assert urls == [f"http://127.0.0.1:{ports[0]}"] and omitted == 0


def _self_signed(tmp_path, days):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "other.test")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(days=90)).not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("other.test")]), False).sign(key, hashes.SHA256()))
    path = tmp_path / "c.pem"
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        + cert.public_bytes(serialization.Encoding.PEM))
    return path


@pytest.mark.parametrize("legacy", [False, True])
def test_tls_audit_on_any_port(tmp_path, monkeypatch, legacy):
    connect = native_engine._connect
    monkeypatch.setattr(native_engine, "_connect", lambda host, *a: connect("127.0.0.1", *a))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(_self_signed(tmp_path, -1))
    if legacy:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server = _serve(http.server.BaseHTTPRequestHandler, tls=ctx)
    try:
        findings = asyncio.run(native_engine.run_native_ssl_scan(f"www.example.test:{server.server_port}"))
    finally:
        server.shutdown()
    signatures = {f["signature"] for f in findings}
    assert {"cert_expired", "cert_untrusted", "cert_name_mismatch"} <= signatures
    assert ("weak_tls" in signatures) is legacy
    assert {f["port"] for f in findings} == {server.server_port}


# ---------------------------------------------------------------- orchestrator

@pytest.fixture
def pipeline(monkeypatch):
    """Create a scan, run it with the given engines replaced, return the stored row."""
    async def nothing(**kwargs):
        return [], []

    async def no_stack(**kwargs):
        return []

    notified = []
    monkeypatch.setattr("backend.scanners.scan_run.notify_scan_finished", notified.append)
    monkeypatch.setattr(orchestrator, "run_external_osint", nothing)
    monkeypatch.setattr(orchestrator, "run_tech_fingerprint", no_stack)

    org = database.create_organization({"name": "Engines A"})

    def create(engines, config=None, targets="127.0.0.1"):
        conn = database.get_db_connection()
        with conn:
            sid = conn.execute(
                "INSERT INTO scans (org_id, name, targets, scan_profile, engines_json, config_json, status, progress) "
                "VALUES (?, 't', ?, 'standard', ?, ?, 'running', 0);",
                (org, targets, json.dumps(engines), json.dumps(config or {})),
            ).lastrowid
        conn.close()
        return sid

    def run(engines, config=None, targets="127.0.0.1"):
        sid = create(engines, config, targets)
        asyncio.run(orchestrator.run_scan_pipeline(sid))
        return database.get_scan_by_id(sid), database.get_findings_for_scan(sid)

    run.create, run.notified = create, notified
    return run


def _net(findings=(), hosts=()):
    async def fake(targets, **kwargs):
        return [dict(h) for h in hosts], [dict(f) for f in findings]
    return fake


def _web(exc=None, result=()):
    async def fake(targets, **kwargs):
        if exc:
            raise exc
        return list(result)
    return fake


HOST = {"ip": "127.0.0.1", "hostname": "127.0.0.1", "os": "",
        "ports": [{"port": 80, "protocol": "tcp", "state": "open", "service": "http"}]}


async def _one_url(*args, **kwargs):
    return ["http://127.0.0.1"], 0


def test_engine_crash_keeps_other_results(pipeline, monkeypatch):
    monkeypatch.setattr(orchestrator, "run_native_net_scan", _net([_f(title="kept", host="127.0.0.1", port=80)], [HOST]))
    monkeypatch.setattr(orchestrator, "discover_web_urls", _one_url)
    monkeypatch.setattr(orchestrator, "run_nuclei_scan", _web(exc=KeyError("boom")))
    scan, findings = pipeline(["native_net", "nuclei", "bogus"])
    status = scan["summary"]["engine_status"]
    assert scan["status"] == "completed" and scan["progress"] == 100
    assert {k: v["status"] for k, v in status.items()} == {"native_net": "ok", "nuclei": "failed", "bogus": "skipped"}
    assert scan["summary"]["incomplete"] is True and [f["title"] for f in findings] == ["kept"]
    assert len(scan["hosts"]) == 1 and pipeline.notified == [scan["id"]]


def test_scan_fails_when_nothing_ran(pipeline, monkeypatch):
    monkeypatch.setattr(orchestrator, "detect_nmap", lambda: {"installed": False})
    scan, _ = pipeline(["nmap"])
    assert scan["status"] == "failed" and scan["summary"]["engine_status"]["nmap"]["status"] == "skipped"


def test_clean_scan_is_complete(pipeline, monkeypatch):
    monkeypatch.setattr(orchestrator, "run_native_net_scan", _net([], [HOST]))
    scan, _ = pipeline(["native_net"])
    assert scan["status"] == "completed" and scan["summary"]["incomplete"] is False
    assert {"critical", "high", "medium", "low", "info", "total_findings", "risk_score", "risk_label"} <= set(scan["summary"])


def test_native_engine_combines_its_phases(pipeline, monkeypatch):
    monkeypatch.setattr(orchestrator, "run_native_net_scan", _net([], [HOST]))
    monkeypatch.setattr(orchestrator, "discover_web_urls", _one_url)
    monkeypatch.setattr(orchestrator, "run_native_ssl_scan", _web(exc=OSError("tls")))
    monkeypatch.setattr(orchestrator, "run_native_web_scan", _web(result=[_f(title="w")]))
    scan, _ = pipeline(["native"])
    assert scan["summary"]["engine_status"]["native"]["status"] == "partial"


def test_name_and_ip_are_one_asset(pipeline, monkeypatch):
    monkeypatch.setattr(orchestrator, "check_targets_nat_loopback", lambda t: {})
    monkeypatch.setattr(orchestrator, "discover_web_urls", _one_url)
    monkeypatch.setattr(orchestrator, "run_native_net_scan", _net(
        [_f(title="a", host="app.test"), _f(title="a", host="192.0.2.7", source_engine="nmap")],
        [{**HOST, "ip": "192.0.2.7", "hostname": "app.test"}]))
    scan, findings = pipeline(["native_net"], targets="app.test")
    assert len(scan["hosts"]) == 1 and [f["host"] for f in findings] == ["app.test"]


def test_ptr_names_are_never_contacted(pipeline, monkeypatch):
    seen = []

    async def tech(hosts_dict, **kwargs):
        seen.extend(h["hostname"] for h in hosts_dict.values())
        return []

    monkeypatch.setattr(orchestrator, "run_native_net_scan", _net([], [{**HOST, "hostname": "ptr.other.test"}]))
    monkeypatch.setattr(orchestrator, "run_tech_fingerprint", tech)
    scan, _ = pipeline(["native_net"])
    assert seen == ["127.0.0.1"] and scan["hosts"][0]["hostname"] == "ptr.other.test"


def test_onion_scan_stops_if_tor_not_confirmed(pipeline, monkeypatch):
    async def tor_ok(**kwargs):
        return {"ok": True, "proxy_url": "socks5h://127.0.0.1:1", "control_port": 1}

    async def rotate(*a):
        return {}

    async def exit_ip(*a, **k):
        return {"ok": True, "ip": "192.0.2.1", "is_tor": False}

    started = []
    monkeypatch.setattr(orchestrator, "ensure_tor_running", tor_ok)
    monkeypatch.setattr(orchestrator, "rotate_tor_circuit", rotate)
    monkeypatch.setattr(tor_engine, "rotate_tor_circuit", rotate)
    monkeypatch.setattr(tor_engine, "get_proxy_exit_ip", exit_ip)
    monkeypatch.setattr(orchestrator, "check_targets_nat_loopback", started.append)
    monkeypatch.setattr(orchestrator, "run_native_net_scan", lambda **k: started.append(k))
    scan, _ = pipeline(["native_net"], {"onion_mode": True})
    assert scan["status"] == "failed" and "Tor" in scan["current_task"] and started == []


def test_proxy_scan_refuses_what_cannot_be_proxied(pipeline, monkeypatch):
    used, forbidden = [], []

    async def exit_ip(url, timeout=0):
        used.append(url)
        return {"ok": True, "ip": "192.0.2.1", "is_tor": False}

    async def net(targets, proxy_url=None, **kwargs):
        used.append(proxy_url)
        return [dict(HOST)], []

    monkeypatch.setattr(orchestrator, "get_proxy_exit_ip", exit_ip)
    monkeypatch.setattr(orchestrator, "run_native_net_scan", net)
    for name in ("run_nmap_scan", "execute_internal_ad_modules", "check_targets_nat_loopback"):
        monkeypatch.setattr(orchestrator, name, lambda *a, _n=name, **k: forbidden.append(_n))
    proxy = "socks5h://user:pw@127.0.0.1:1080"
    scan, _ = pipeline(["nmap", "internal_ad"], {"proxy_url": seal_value(proxy)})
    status = scan["summary"]["engine_status"]
    assert used == [proxy, proxy] and forbidden == []
    assert [status[k]["status"] for k in ("nmap", "internal_ad", "native_net")] == ["skipped", "skipped", "ok"]
    assert "pw" not in json.dumps(scan["summary"])


def test_stop_keeps_partial_results_and_is_final(pipeline, monkeypatch):
    started = []

    async def net(targets, should_stop=None, status=None, **kwargs):
        orchestrator.stop_scan(sid)
        while not should_stop():
            await asyncio.sleep(0.05)
        return [dict(HOST)], [_f(title="early", host="127.0.0.1")]

    monkeypatch.setattr(orchestrator, "run_native_net_scan", net)
    monkeypatch.setattr(orchestrator, "run_nuclei_scan", lambda **k: started.append(k))
    sid = pipeline.create(["native_net", "nuclei"])
    asyncio.run(orchestrator.run_scan_pipeline(sid))
    scan = database.get_scan_by_id(sid)
    assert scan["status"] == "stopped" and scan["summary"]["incomplete"] is True and started == []
    assert [f["title"] for f in database.get_findings_for_scan(sid)] == ["early"] and pipeline.notified == []


def test_secrets_dropped_when_stopped_in_queue(pipeline):
    sid = pipeline.create(["native_net"])
    for _ in range(3):
        orchestrator.SCAN_CONCURRENCY_SEM.acquire()
    try:
        orchestrator.store_ephemeral_scan_secrets(sid, {"password": "x"})
        orchestrator.start_scan_in_background(sid)
        thread = orchestrator.SCAN_THREADS[sid]
        assert orchestrator.stop_scan(sid) is True
    finally:
        for _ in range(3):
            orchestrator.SCAN_CONCURRENCY_SEM.release()
    thread.join(10)
    assert sid not in orchestrator._EPHEMERAL_SCAN_SECRETS and sid not in orchestrator.STOP_FLAGS
    assert database.get_scan_by_id(sid)["status"] == "stopped"


def test_triage_during_scan_survives_next_save(pipeline, monkeypatch):
    async def nuclei(targets, **kwargs):
        conn = database.get_db_connection()
        with conn:
            conn.execute("UPDATE findings SET status = 'false_positive' WHERE scan_id = ?;", (sid,))
        conn.close()
        return []

    monkeypatch.setattr(orchestrator, "run_native_net_scan", _net([_f(title="triaged", host="127.0.0.1", port=80)], [HOST]))
    monkeypatch.setattr(orchestrator, "discover_web_urls", _one_url)
    monkeypatch.setattr(orchestrator, "run_nuclei_scan", nuclei)
    sid = pipeline.create(["native_net", "nuclei"])
    asyncio.run(orchestrator.run_scan_pipeline(sid))
    assert [f["status"] for f in database.get_findings_for_scan(sid)] == ["false_positive"]
