import asyncio
import sys
import time

import httpx
import pytest

from backend.scanners.common import (
    bounded_request, expand_group, parse_target, parse_targets, run_process, safe_get,
)


@pytest.mark.parametrize("raw,kind,host,port,scheme", [
    ("10.0.0.1", "ip", "10.0.0.1", None, None),
    ("10.0.0.1:8443", "ip", "10.0.0.1", 8443, None),
    ("2001:db8::1", "ip", "2001:db8::1", None, None),
    ("[2001:db8::1]:443", "ip", "2001:db8::1", 443, None),
    ("https://[::1]:8443/x", "ip", "::1", 8443, "https"),
    ("Example.COM", "host", "example.com", None, None),
    ("https://example.com:9443/app", "host", "example.com", 9443, "https"),
    ("10.0.0.0/24", "network", "10.0.0.0/24", None, None),
    ("10.0.0.7/32", "ip", "10.0.0.7", None, None),
    ("192.168.1.1-50", "range", "192.168.1.1-192.168.1.50", None, None),
])
def test_parse_target(raw, kind, host, port, scheme):
    t = parse_target(raw)
    assert (t.kind, t.host, t.port, t.scheme) == (kind, host, port, scheme)


@pytest.mark.parametrize("raw", ["-oN/tmp/x", "a b", "http://", "ftp://x", "host;id", "$(id)", "1.2.3.400", "h:99999", "http://[bad", "", "10.0.0.9-3"])
def test_parse_target_rejects(raw):
    with pytest.raises(ValueError):
        parse_target(raw)


def test_parse_targets_and_expand():
    good, bad = parse_targets("10.0.0.1, 10.0.0.1;example.com\n-iL/etc/passwd")
    assert [t.host for t in good] == ["10.0.0.1", "example.com"] and bad == ["-iL/etc/passwd"]
    assert expand_group(parse_target("10.0.0.0/30")) == (["10.0.0.1", "10.0.0.2"], 0)
    addresses, omitted = expand_group(parse_target("10.0.0.0/8"), limit=10)
    assert len(addresses) == 10 and omitted == 2**24 - 2 - 10
    assert expand_group(parse_target("10.0.0.1-3"))[0] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert parse_target("[::1]:8443").url("https") == "https://[::1]:8443"


def test_run_process_keeps_partial_output_and_kills():
    code = "import time,sys\nprint('early',flush=True)\ntime.sleep(60)"
    started = time.monotonic()
    res = asyncio.run(run_process([sys.executable, "-c", code], timeout=2))
    assert res.timed_out and not res.ok and b"early" in res.stdout
    lines = []
    res = asyncio.run(run_process([sys.executable, "-c", code], timeout=30, on_line=lines.append, should_stop=lambda: bool(lines)))
    assert res.stopped and lines == ["early"]
    assert time.monotonic() - started < 20
    res = asyncio.run(run_process([sys.executable, "-c", "import sys;sys.stdout.write(sys.stdin.read()*2);sys.exit(3)"], timeout=20, input_data=b"ab"))
    assert res.returncode == 3 and res.text == "abab"


def test_http_reads_are_bounded_and_redirects_stay_in_scope():
    hits = []

    async def endless():
        while True:
            yield b"x" * 65536

    def handler(request):
        hits.append(str(request.url))
        if request.url.path == "/big":
            return httpx.Response(200, content=endless())
        if request.url.path == "/ssrf":
            return httpx.Response(302, headers={"location": "http://127.0.0.1:8080/admin"})
        if request.url.path == "/ok":
            return httpx.Response(301, headers={"location": "https://www.target.test/final"})
        return httpx.Response(200, text="done")

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            big = await bounded_request(c, "GET", "http://target.test/big", max_bytes=100_000)
            ssrf = await safe_get(c, "http://target.test/ssrf")
            ok = await safe_get(c, "http://target.test/ok")
            return big, ssrf, ok

    big, ssrf, ok = asyncio.run(run())
    assert len(big.body) == 100_000 and big.truncated
    assert ssrf.status == 302 and not any("127.0.0.1" in h for h in hits)
    assert ok.text == "done"
