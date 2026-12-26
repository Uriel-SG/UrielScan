"""Regression tests for the recon / cloud / internal-AD / tech-CVE / OSINT / AI engines (engines B).

Offline and fast: no third-party host is contacted. tests/conftest.py gives each process its own DB and key.
"""

import asyncio
import io
import json
import os
import time
import zipfile

import pytest

from backend.scanners import internal_ad_engine as iad
from backend.scanners import osint_engine as osint
from backend.scanners import prowler_engine as prow
from backend.scanners import tech_cve_engine as tcve
from backend.scanners import wordlists as wl
from backend import ai_engine as ai


# --------------------------------------------------------------------------- Prowler / cloud

def test_cloud_credentials_roundtrip_and_masking():
    creds = {"aws_access_key_id": "AKIA-NOT-REAL-7890", "aws_secret_access_key": "super-secret-value-xyz"}
    enc = prow.encrypt_cloud_credentials(creds)
    assert "super-secret-value-xyz" not in enc
    assert prow.decrypt_cloud_credentials(enc) == creds
    masked = prow.mask_cloud_credentials(creds)
    blob = json.dumps(masked)
    assert "super-secret-value-xyz" not in blob
    assert masked["aws_secret_access_key"] == "***configured***"
    # The access key id is an identifier: only its tail is shown, never in full
    assert masked["aws_access_key_id"].endswith("7890") and "AKIATESTKEY" not in masked["aws_access_key_id"]
    assert prow.decrypt_cloud_credentials("v1:garbage") == {}


def test_validate_cloud_credentials_requires_customer_creds():
    with pytest.raises(ValueError):
        prow.validate_cloud_credentials("aws", {})
    with pytest.raises(ValueError):
        prow.validate_cloud_credentials("aws", {"aws_access_key_id": "x"})  # secret missing
    prow.validate_cloud_credentials("aws", {"aws_access_key_id": "x", "aws_secret_access_key": "y"})
    with pytest.raises(ValueError):
        prow.validate_cloud_credentials("unknownprov", {"x": "y"})


def test_vet_kubeconfig_rejects_exec_and_file_paths():
    safe = (
        "apiVersion: v1\nkind: Config\n"
        "clusters:\n- name: c\n  cluster:\n    server: https://10.0.0.1:6443\n    certificate-authority-data: AAAA\n"
        "users:\n- name: u\n  user:\n    token: abc\n"
        "contexts:\n- name: ctx\n  context:\n    cluster: c\n    user: u\n"
        "current-context: ctx\n"
    )
    out = prow.vet_kubeconfig(safe)
    assert "https://10.0.0.1:6443" in out and "token" in out
    exec_cfg = safe.replace("    token: abc", "    exec:\n      command: /bin/sh")
    with pytest.raises(ValueError):
        prow.vet_kubeconfig(exec_cfg)
    path_cfg = safe.replace("    token: abc", "    tokenFile: /etc/passwd")
    with pytest.raises(ValueError):
        prow.vet_kubeconfig(path_cfg)


def test_resolve_compliance_per_provider():
    assert prow.resolve_compliance("aws", "cis_3.0_aws") == "cis_3.0_aws"
    assert prow.resolve_compliance("aws", "iso27001_2022") == "iso27001_2022_aws"
    assert prow.resolve_compliance("aws", "nist_800_53") == "nist_800_53_revision_5_aws"
    assert prow.resolve_compliance("azure", "") == ""
    with pytest.raises(ValueError):
        prow.resolve_compliance("github", "cis_3.0_aws")


def test_prowler_ocsf_pass_rate_none_and_truncation():
    # No records evaluated -> pass_rate is None (absence of result is not a perfect score)
    posture, findings = prow.parse_prowler_ocsf_json("[]", "aws")
    assert posture["pass_rate"] is None and posture["total_checks"] == 0 and findings == []

    records = json.dumps([
        {"status_code": "PASS", "severity": "low", "cloud": {"account": {"uid": "111"}},
         "resources": [{"group": {"name": "s3"}}]},
        {"status_code": "FAIL", "severity": "critical", "cloud": {"account": {"uid": "222"}},
         "resources": [{"uid": "arn:x", "group": {"name": "s3"}}],
         "finding_info": {"title": "Public bucket"}},
    ])
    posture, findings = prow.parse_prowler_ocsf_json(records, "aws", compliance="cis_3.0_aws")
    assert posture["pass_rate"] == 50.0 and posture["truncated"] is False
    assert posture["accounts"] == ["111", "222"]
    assert len(findings) == 1 and "[Prowler/AWS]" in findings[0]["title"]

    # A cut-off array (interrupted Prowler) still yields the complete objects + a truncated flag
    cut = '[{"status_code":"FAIL","severity":"high","resources":[{"group":{"name":"iam"}}],"finding_info":{"title":"x"}},{"stat'
    posture2, findings2 = prow.parse_prowler_ocsf_json(cut, "aws")
    assert posture2["truncated"] is True and len(findings2) == 1


# --------------------------------------------------------------------------- NetExec

def test_netexec_never_leaks_password_or_hashes():
    out = "\n".join([
        r"SMB 10.0.0.5 445 DC01 [+] corp\\administrator:Sup3rSecret! (Pwn3d!)",
        r"SMB 10.0.0.5 445 DC01 [*] Windows Server 2022 (name:DC01) (domain:corp) (signing:False) (SMBv1:True)",
        r"SMB 10.0.0.5 445 DC01 FINANCE READ,WRITE",
        r"LDAP 10.0.0.5 389 DC01 $krb5tgs$23$*svc_sql$CORP$...$deadbeef",
    ])
    findings = iad.parse_netexec_output(out, "10.0.0.0/24", "smb", authenticated=True)
    blob = json.dumps(findings)
    assert "Sup3rSecret!" not in blob and "deadbeef" not in blob
    titles = " | ".join(f["title"] for f in findings)
    assert "SMB Signing" in titles and "SMBv1" in titles


def test_netexec_share_dedup_and_authed_admin_skip():
    # Unauthenticated WRITE share is high; a default share without WRITE is ignored
    out = "SMB 10.0.0.6 445 H [*] Windows (name:H) (signing:True)\nSMB 10.0.0.6 445 H DATA READ,WRITE\nSMB 10.0.0.6 445 H NETLOGON READ"
    fnd = iad.parse_netexec_output(out, "10.0.0.6", "smb", authenticated=False)
    share_titles = [f for f in fnd if "Share" in f["title"]]
    assert any("WRITE" in f["title"] for f in share_titles)
    # Authenticated: C$/ADMIN$ readable only means the audit account is admin, reported once not per disk
    authed = "SMB 10.0.0.6 445 H C$ READ\nSMB 10.0.0.6 445 H ADMIN$ READ"
    fnd2 = iad.parse_netexec_output(authed, "10.0.0.6", "smb", authenticated=True)
    assert not any("Share" in f["title"] for f in fnd2)


def test_netexec_hosts_parse():
    out = "SMB 10.0.0.9 445 SRV [*] Windows Server 2019 (name:SRV) (domain:corp) (signing:True)"
    hosts = iad.parse_netexec_hosts(out)
    assert "10.0.0.9" in hosts and hosts["10.0.0.9"]["ports"][0]["port"] == 445


# --------------------------------------------------------------------------- enum4linux-ng

def test_enum4linux_new_policy_schema():
    data = json.dumps({
        "shares": {
            "IPC$": {"access": {"mapping": "ok", "listing": "denied"}},
            "BACKUPS": {"access": {"mapping": "ok", "listing": "ok"}},
        },
        "users": {"1000": {"username": "svc"}, "1001": {"username": "guest"}},
        "policy": {
            "Domain password information": {"Minimum password length": 5},
            "Domain lockout information": {"Lockout threshold": "None"},
        },
    })
    summary, findings = iad.parse_enum4linux_ng_json(data, "10.0.0.12")
    assert summary["open_shares"] == ["BACKUPS"]
    assert any("Password Policy" in f["title"] for f in findings)
    assert any("Share Aperta: BACKUPS" in f["title"] for f in findings)


# --------------------------------------------------------------------------- BloodHound

def _bh_zip(users=None, computers=None, domains=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("users.json", json.dumps({"meta": {"type": "users"}, "data": users or []}))
        zf.writestr("computers.json", json.dumps({"meta": {"type": "computers"}, "data": computers or []}))
        zf.writestr("domains.json", json.dumps({"meta": {"type": "domains"}, "data": domains or []}))
    return buf.getvalue()


def test_bloodhound_dcsync_requires_both_rights_and_excludes_tier0():
    domains = [{
        "Properties": {"name": "CORP.LOCAL", "domain": "CORP.LOCAL", "highvalue": True},
        "Aces": [
            {"PrincipalSID": "S-1-5-21-1-2-3-1104", "RightName": "GetChanges"},   # only one half of DCSync
            {"PrincipalSID": "S-1-5-21-1-2-3-512", "RightName": "GenericAll"},    # Domain Admins: tier0, ignored
        ],
    }]
    summary, findings = iad.analyze_bloodhound_archive(_bh_zip(domains=domains), "bh.zip")
    assert summary["dangerous_acls"] == 0

    domains2 = [{
        "Properties": {"name": "CORP.LOCAL", "domain": "CORP.LOCAL", "highvalue": True},
        "Aces": [
            {"PrincipalSID": "S-1-5-21-1-2-3-1104", "RightName": "GetChanges"},
            {"PrincipalSID": "S-1-5-21-1-2-3-1104", "RightName": "GetChangesAll"},
        ],
    }]
    summary2, findings2 = iad.analyze_bloodhound_archive(_bh_zip(domains=domains2), "bh.zip")
    assert summary2["dangerous_acls"] == 1
    assert any("DCSync" in f["evidence"] for f in findings2)


def test_bloodhound_bad_uploads_raise_valueerror():
    with pytest.raises(ValueError):
        iad.analyze_bloodhound_archive(b"not a zip and not json", "x.zip")
    with pytest.raises(ValueError):
        iad.analyze_bloodhound_archive(b"PK\x03\x04 broken zip bytes", "x.zip")
    with pytest.raises(ValueError):
        iad.analyze_bloodhound_archive(json.dumps({"hello": "world"}).encode(), "x.json")


# --------------------------------------------------------------------------- AzureHound

def test_azurehound_real_schema_and_microsoft_app_skip():
    items = [
        {"kind": "AZTenant", "data": {"tenantId": "t1", "id": "t1", "displayName": "Acme"}},
        {"kind": "AZRole", "data": {"tenantId": "t1", "id": "role-ga", "templateId": "62e90394-69f5-4237-9190-012177145e10"}},
    ]
    # 6 distinct Global Admins via the real roleAssignments list schema
    for i in range(6):
        items.append({"kind": "AZRoleAssignment", "data": {
            "tenantId": "t1",
            "roleAssignments": [{"roleDefinitionId": "role-ga", "principalId": f"p{i}", "principalDisplayName": f"Admin{i}"}],
        }})
    # A high-risk Graph app role by GUID, plus a Microsoft first-party SP that must be ignored
    items.append({"kind": "AZServicePrincipal", "data": {"tenantId": "t1", "id": "msftsp", "appOwnerOrganizationId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a"}})
    items.append({"kind": "AZAppRoleAssignment", "data": {"tenantId": "t1", "principalId": "ci", "principalDisplayName": "CI", "appRoleId": "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"}})
    items.append({"kind": "AZAppRoleAssignment", "data": {"tenantId": "t1", "principalId": "msftsp", "appRoleId": "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"}})
    raw = json.dumps({"data": items}).encode()
    summary, findings = iad.analyze_azurehound_json(raw, "az.json")
    assert summary["tenant"] == "Acme"
    assert summary["global_admins"] == 6
    assert summary["risky_graph_apps"] == 1  # the Microsoft first-party SP is not counted


# --------------------------------------------------------------------------- target / credential validation

def test_internal_target_and_username_validation():
    assert iad.validate_internal_target("10.0.0.0/24") == "10.0.0.0/24"
    assert iad.validate_internal_target("dc01.corp.local") == "dc01.corp.local"
    for bad in ("-u", "../etc/passwd", "a b", "x;y", "10.0.0.1 ; rm"):
        with pytest.raises(ValueError):
            iad.validate_internal_target(bad)
    assert iad.validate_internal_targets("10.0.0.1, dc01.corp.local") == ["10.0.0.1", "dc01.corp.local"]
    with pytest.raises(ValueError):
        iad._validate_username("-flag")
    with pytest.raises(ValueError):
        iad._validate_domain("bad domain!")


def test_responder_active_requires_interface():
    with pytest.raises(ValueError):
        asyncio.run(iad.run_lan_broadcast_audit(mode="active", active_authorized=False))
    with pytest.raises(ValueError):
        asyncio.run(iad.run_lan_broadcast_audit(mode="active", active_authorized=True, interface="all"))


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="Linux and macOS only")
def test_responder_active_without_root_is_an_error_not_a_clean_result(monkeypatch, tmp_path):
    monkeypatch.setattr(iad, "_responder_home", lambda: tmp_path)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    with pytest.raises(RuntimeError, match="root"):
        asyncio.run(iad.run_lan_broadcast_audit(mode="active", active_authorized=True, interface="eth0"))
    with pytest.raises(RuntimeError, match="root"):
        iad.start_responder_session(mode="active", active_authorized=True, interface="eth0")


# --------------------------------------------------------------------------- AI engine

def test_ai_base_url_ssrf_guard():
    assert ai._resolve_ai_base_url("http://127.0.0.1:11434/v1", "ollama").startswith("http://127.0.0.1")
    for bad in ("http://169.254.169.254/v1", "http://2852039166/v1", "http://user:pass@host/v1",
                "http://host/v1?x=1"):
        with pytest.raises(ValueError):
            ai._resolve_ai_base_url(bad, "ollama")
    # openai never goes to loopback: such a url is normalised to the public endpoint, not used as-is
    assert ai._resolve_ai_base_url("http://127.0.0.1:11434/v1", "openai") == "https://api.openai.com/v1"
    assert ai._resolve_ai_base_url("", "openai") == "https://api.openai.com/v1"
    # a genuine private endpoint is refused for openai (only ollama + allowlist may use private ranges)
    with pytest.raises(ValueError):
        ai._resolve_ai_base_url("https://10.1.2.3/v1", "openai")


def test_ai_offline_never_praises_incomplete_scan():
    scan = {"targets": "example.com", "completed_at": "2026-01-01"}
    engine_status = {"nmap": {"status": "failed", "reason": "crash"}, "nuclei": {"status": "ok"}}
    res = asyncio.run(ai.analyze_findings(
        scan=scan, findings=[], org={"name": "Acme"}, scanner_settings={"ai_provider": "offline"},
        mode="purple", lang="en", engine_status=engine_status,
    ))
    assert res["incomplete_scan"] is True
    low = res["executive_summary"].lower()
    assert "excellent" not in low and "did not complete" in low
    assert "ai_error" in res


def test_ai_coerce_json_handles_fences():
    assert ai._coerce_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert ai._coerce_json('prefix {"a": 2} suffix') == {"a": 2}
    assert ai._coerce_json("not json at all") is None


# --------------------------------------------------------------------------- tech / CVE fingerprint

def test_meta_generator_regex_is_linear():
    # A crafted <meta without a closing '>' used to backtrack catastrophically: must stay well under a second
    payload = "<meta " + ("a" * 50000)
    start = time.monotonic()
    tcve._detect_from_html_and_headers("https://x", {}, payload)
    assert time.monotonic() - start < 1.0


def test_fingerprint_versions_and_no_false_positives():
    html = (
        '<meta name="generator" content="WordPress 6.4.2">'
        '<script src="/assets/jquery-3.5.1.min.js"></script>'
        '<script src="/assets/jquery.validate.min.js?ver=1.19"></script>'
        '<script src="/assets/bootstrap-datepicker.min.js?ver=1.9.0"></script>'
        '<link href="/wp-content/plugins/contact-form-7/style.css?ver=5.8.1">'
    )
    items = tcve._detect_from_html_and_headers("https://site", {"Server": "nginx/1.24.0"}, html)
    by = {i["name"].lower(): i for i in items}
    assert by["wordpress"]["version"] == "6.4.2"
    assert by["jquery"]["version"] == "3.5.1"
    assert by["nginx"]["version"] == "1.24.0"
    # bootstrap-datepicker must not be reported as Bootstrap 1.9.0
    assert "bootstrap" not in by
    wp_plugin = next((i for i in items if "contact-form-7" in i["name"]), None)
    assert wp_plugin and wp_plugin["version"] == "5.8.1"


def test_simplehttp_no_longer_maps_to_python_cpe():
    assert tcve._build_cpe23("SimpleHTTP", "0.6") == ""
    assert tcve._build_cpe23("nginx", "1.24.0").startswith("cpe:2.3:a:f5:nginx:1.24.0")


def test_nvd_returns_none_without_cpe():
    # No usable CPE -> None (component could not be checked), never an empty "all clear"
    assert asyncio.run(tcve._fetch_nvd_cves(None, "SomeApp", "1.0", "")) is None


# --------------------------------------------------------------------------- OSINT

def test_osint_no_local_dns_in_proxy_mode():
    # With resolve_dns False only literal public IPs survive; a hostname is not resolved locally
    ips = osint._extract_public_ips(["example.com", "8.8.8.8", "10.0.0.1"], None, resolve_dns=False)
    assert ips == ["8.8.8.8"]


def test_osint_cdn_suppresses_exposure_findings():
    row = {"ip": "1.2.3.4", "ports": [22, 3389], "vulns": ["CVE-2024-1"], "tags": [],
           "org": "Cloudflare, Inc.", "greynoise_classification": "unknown"}
    findings = osint._build_osint_findings(row)
    assert findings == []  # exposure on a CDN edge IP is the CDN's, not the customer's
    row["org"] = "Acme Hosting"
    assert len(osint._build_osint_findings(row)) >= 1


# --------------------------------------------------------------------------- wordlists

def test_wordlist_sanitize_and_quota(tmp_path, monkeypatch):
    monkeypatch.setattr(wl, "CUSTOM_WORDLISTS_DIR", tmp_path / "custom")
    monkeypatch.setattr(wl, "MAX_CUSTOM_WORDLISTS_PER_CATEGORY", 2)
    assert wl.sanitize_wordlist_filename("../../evil.txt") == "evil.txt"
    wl.save_custom_wordlist("dns", "a.txt", b"one\ntwo\n")
    wl.save_custom_wordlist("dns", "b.txt", b"three\n")
    with pytest.raises(ValueError):
        wl.save_custom_wordlist("dns", "c.txt", b"four\n")  # quota reached
    with pytest.raises(ValueError):
        wl.save_custom_wordlist("dns", "d.txt", b"\x00binary")
    assert wl.delete_custom_wordlist("dns", "a.txt") is True


# --------------------------------------------------------------------------- recon and Responder

def _mock_client(monkeypatch, handler):
    from backend.scanners import recon_engine as recon
    real = recon.httpx.AsyncClient
    monkeypatch.setattr(recon.httpx, "AsyncClient", lambda **kw: real(transport=recon.httpx.MockTransport(handler)))
    monkeypatch.setattr(recon, "get_httpx_bin_path", lambda: None)
    return recon


def test_probe_stays_on_host_and_reads_a_bounded_page(monkeypatch):
    import httpx
    asked = []

    def handler(request):
        asked.append(request.url.host)
        if request.url.host == "away.example.com":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest"})
        return httpx.Response(200, text="<title>Hi</title>" + "x" * 3_000_000)

    recon = _mock_client(monkeypatch, handler)
    rows = {r["subdomain"]: r for r in asyncio.run(recon.run_httpx_probe(["away.example.com", "big.example.com"]))}
    assert "169.254.169.254" not in asked
    assert rows["away.example.com"]["redirected_offsite"] is True
    assert rows["big.example.com"]["title"] == "Hi" and rows["big.example.com"]["content_length"] <= 256_000


def test_release_assets_are_pinned(monkeypatch):
    from backend.scanners import recon_engine as recon
    from backend.scanners.release_fetch import PINNED_RELEASES
    for system, machine in (("Windows", "AMD64"), ("Windows", "ARM64"), ("Linux", "x86_64"), ("Linux", "aarch64"), ("Darwin", "arm64")):
        monkeypatch.setattr(recon.platform, "system", lambda s=system: s)
        monkeypatch.setattr(recon.platform, "machine", lambda m=machine: m)
        for repo, tool in (("projectdiscovery/subfinder", "subfinder"), ("projectdiscovery/httpx", "httpx")):
            assert recon._pd_asset_match(sorted(PINNED_RELEASES[repo]["sha256"]), tool), (system, machine, tool)


def test_tampered_download_is_discarded(tmp_path, monkeypatch):
    import httpx
    from backend.scanners import release_fetch
    real = httpx.AsyncClient
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=b"evil"))
    monkeypatch.setattr(release_fetch.httpx, "AsyncClient", lambda **kw: real(transport=transport))
    with pytest.raises(RuntimeError):
        asyncio.run(release_fetch.download_verified("https://x.example/a.zip", tmp_path / "a.zip", "0" * 64))
    assert list(tmp_path.iterdir()) == []


def test_starting_responder_twice_does_not_hang():
    import threading
    from backend.scanners import internal_ad_engine as ad
    with ad._RESPONDER_LOCK:
        before = ad._RESPONDER_STATE["running"]
        ad._RESPONDER_STATE["running"] = True
    out = []
    t = threading.Thread(target=lambda: out.append(ad.start_responder_session()), daemon=True)
    try:
        t.start()
        t.join(5)
        assert not t.is_alive() and out[0]["running"] is True
    finally:
        ad._RESPONDER_STATE["running"] = before
