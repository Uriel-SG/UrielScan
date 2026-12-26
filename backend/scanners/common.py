"""Primitives shared by every engine: target parsing, child processes, bounded HTTP reads, engine outcome."""

import asyncio
import ipaddress
import itertools
import os
import re
import signal
import subprocess
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import httpx

from backend.privileges import grant_raw_network

# ---------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------

_HOST_RE = re.compile(r"^(?=.{1,253}\.?$)(?!-)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.(?!-)[A-Za-z0-9_-]{1,63})*\.?$")
_RANGE_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})$")


@dataclass(frozen=True)
class Target:
    raw: str
    kind: str                     # "ip" | "host" | "network" | "range"
    host: str                     # bare address/name, no brackets; "10.0.0.0/24" or "10.0.0.1-10.0.0.9" for groups
    port: Optional[int] = None    # only when the user wrote one
    scheme: Optional[str] = None  # "http" | "https" when the user wrote a URL
    path: str = "/"

    @property
    def is_ipv6(self) -> bool:
        return ":" in self.host

    @property
    def is_group(self) -> bool:
        return self.kind in ("network", "range")

    def url(self, scheme: Optional[str] = None, port: Optional[int] = None) -> str:
        use_scheme = scheme or self.scheme or "http"
        use_port = port or self.port
        default = {"http": 80, "https": 443}.get(use_scheme)
        return f"{use_scheme}://{url_host(self.host)}{f':{use_port}' if use_port and use_port != default else ''}"


def url_host(host: str) -> str:
    """Bracket IPv6 literals for use in a URL."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _parse_port(text: str) -> int:
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise ValueError(f"invalid port {text!r}")
    return int(text)


def parse_target(entry: str) -> Target:
    """Parse one target: IPv4/IPv6, host, host:port, URL, CIDR, or IPv4 range. Raises ValueError."""
    raw = (entry or "").strip()
    if "://" in raw:
        raw = re.split(r"[?#]", raw, maxsplit=1)[0]  # the query is never used, and '&' is legitimate there
    if not raw or raw.startswith("-") or re.search(r"[\s\x00-\x1f\"'`;|&$<>\\]", raw):
        raise ValueError(f"invalid target {entry!r}")

    if "://" in raw:
        parts = urllib.parse.urlsplit(raw)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError(f"unsupported URL {raw!r}")
        base = parse_target(f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname)
        return Target(raw, base.kind, base.host, parts.port, parts.scheme.lower(), parts.path or "/")

    if "/" in raw:
        head, tail = raw.split("/", 1)
        if tail.isdigit():
            net = ipaddress.ip_network(raw, strict=False)
            if net.num_addresses == 1:
                return Target(raw, "ip", str(net.network_address))
            return Target(raw, "network", str(net))
        base = parse_target(head)
        return Target(raw, base.kind, base.host, base.port, None, "/" + tail)

    match = _RANGE_RE.match(raw)
    if match:
        first = ipaddress.IPv4Address(match.group(1))
        end = match.group(2)
        last = ipaddress.IPv4Address(end if "." in end else f"{str(first).rsplit('.', 1)[0]}.{end}")
        if last < first:
            raise ValueError(f"invalid range {raw!r}")
        return Target(raw, "range", f"{first}-{last}")

    if raw.startswith("["):
        addr, sep, rest = raw[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise ValueError(f"invalid target {raw!r}")
        return Target(raw, "ip", str(ipaddress.IPv6Address(addr)), _parse_port(rest[1:]) if rest else None)
    try:
        return Target(raw, "ip", str(ipaddress.ip_address(raw)))
    except ValueError:
        pass

    host, sep, port_txt = raw.partition(":")
    port = _parse_port(port_txt) if sep else None
    if re.fullmatch(r"[\d.]+", host):
        return Target(raw, "ip", str(ipaddress.IPv4Address(host)), port)
    if not _HOST_RE.match(host):
        raise ValueError(f"invalid host {host!r}")
    return Target(raw, "host", host.rstrip(".").lower(), port)


def parse_targets(text: Any) -> Tuple[List[Target], List[str]]:
    """Split on commas/semicolons/whitespace. Returns (unique valid targets, rejected entries)."""
    entries = re.split(r"[\s,;]+", text) if isinstance(text, str) else [str(t) for t in (text or [])]
    good: Dict[Tuple[Any, ...], Target] = {}
    bad: List[str] = []
    for entry in entries:
        if not entry:
            continue
        try:
            t = parse_target(entry)
        except ValueError:
            bad.append(entry)
            continue
        good.setdefault((t.host, t.port, t.scheme, t.path), t)
    return list(good.values()), bad


def expand_group(target: Target, limit: int = 1024) -> Tuple[List[str], int]:
    """Addresses of a network/range, capped at limit. Returns (addresses, number left out)."""
    if target.kind == "network":
        net = ipaddress.ip_network(target.host)
        total = net.num_addresses - (2 if net.version == 4 and net.prefixlen < 31 else 0)
        addresses = [str(ip) for ip in itertools.islice(net.hosts(), limit)]
    elif target.kind == "range":
        first, last = (int(ipaddress.IPv4Address(p)) for p in target.host.split("-"))
        total = last - first + 1
        addresses = [str(ipaddress.IPv4Address(first + i)) for i in range(min(total, limit))]
    else:
        return [target.host], 0
    return addresses, max(0, total - len(addresses))


# ---------------------------------------------------------------------
# Child processes
# ---------------------------------------------------------------------

StopCheck = Optional[Callable[[], bool]]


@dataclass
class ProcResult:
    returncode: Optional[int]
    stdout: bytes = b""
    stderr: bytes = b""
    timed_out: bool = False
    stopped: bool = False
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.stopped

    @property
    def text(self) -> str:
        return self.stdout.decode("utf-8", "replace")

    def error_tail(self, limit: int = 400) -> str:
        return self.stderr.decode("utf-8", "replace").strip()[-limit:]


def _kill_tree(proc: "asyncio.subprocess.Process") -> None:
    if proc.returncode is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=10, check=False)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except (OSError, ProcessLookupError):
        pass


async def run_process(
    args: Sequence[str],
    *,
    timeout: float,
    should_stop: StopCheck = None,
    on_line: Optional[Callable[[str], None]] = None,
    input_data: Optional[bytes] = None,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[str] = None,
    max_output: int = 64 * 1024 * 1024,
    raw_network: bool = False,
) -> ProcResult:
    """Run a command (never through a shell) and always reap it, with all its children.

    Output produced before a timeout or a stop is returned, not lost. ``on_line`` receives stdout lines live.
    ``raw_network`` lets this program alone use raw sockets (only if privileges.raw_network_available()).
    Raises only if the program cannot be started.
    """
    options: Dict[str, Any] = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {"start_new_session": True}
    if raw_network:
        options["preexec_fn"] = grant_raw_network
    proc = await asyncio.create_subprocess_exec(
        *[str(a) for a in args],
        stdin=asyncio.subprocess.PIPE if input_data is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        cwd=cwd,
        **options,
    )
    result = ProcResult(returncode=None)
    out, err = bytearray(), bytearray()

    async def pump(stream: asyncio.StreamReader, sink: bytearray, cap: int, live: bool) -> None:
        pending = b""
        while chunk := await stream.read(65536):
            room = cap - len(sink)
            if room > 0:
                sink.extend(chunk[:room])
            if len(chunk) > room:
                result.truncated = result.truncated or live
            if live and on_line:
                *lines, pending = (pending + chunk).split(b"\n")
                for line in lines:
                    on_line(line.decode("utf-8", "replace").rstrip("\r"))
                pending = pending[-1_000_000:]
        if live and on_line and pending:
            on_line(pending.decode("utf-8", "replace"))

    async def feed() -> None:
        if input_data is not None:
            try:
                proc.stdin.write(input_data)
                await proc.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                proc.stdin.close()

    async def whole() -> None:
        await asyncio.gather(feed(), pump(proc.stdout, out, max_output, True), pump(proc.stderr, err, 1024 * 1024, False))
        await proc.wait()

    task = asyncio.ensure_future(whole())
    deadline = asyncio.get_running_loop().time() + timeout
    try:
        while not task.done():
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                result.timed_out = True
                break
            if should_stop and should_stop():
                result.stopped = True
                break
            await asyncio.wait({task}, timeout=min(0.5, remaining))
    finally:
        if not task.done():
            await asyncio.to_thread(_kill_tree, proc)
            await asyncio.wait({task}, timeout=5)
            task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        except Exception:
            if not (result.timed_out or result.stopped):
                raise
    result.returncode = proc.returncode
    result.stdout, result.stderr = bytes(out), bytes(err)
    return result


# ---------------------------------------------------------------------
# HTTP reads from hostile servers
# ---------------------------------------------------------------------

@dataclass
class HttpResult:
    status: int
    headers: httpx.Headers
    url: httpx.URL
    body: bytes = b""
    truncated: bool = False

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


async def bounded_request(
    client: httpx.AsyncClient,
    method: str,
    url: Any,
    *,
    max_bytes: int = 512_000,
    total_timeout: float = 15.0,
    **kwargs: Any,
) -> HttpResult:
    """One request with a cap on size and on *total* time. Never follows redirects: see safe_get."""

    async def _run() -> HttpResult:
        headers = {"Accept-Encoding": "identity", **(kwargs.pop("headers", None) or {})}
        async with client.stream(method, url, headers=headers, follow_redirects=False, **kwargs) as resp:
            if resp.is_stream_consumed:  # already in memory (in-process transports)
                data = resp.content
                return HttpResult(resp.status_code, resp.headers, resp.url, data[:max_bytes], len(data) > max_bytes)
            body = bytearray()
            # aiter_raw: a compressed reply sent anyway must not be inflated in memory
            async for chunk in resp.aiter_raw(16384):
                body.extend(chunk)
                if len(body) >= max_bytes:
                    break
            return HttpResult(resp.status_code, resp.headers, resp.url, bytes(body[:max_bytes]), len(body) >= max_bytes)

    return await asyncio.wait_for(_run(), total_timeout)


def same_site(a: str, b: str) -> bool:
    """Same host, ignoring a leading www."""
    return a.lower().removeprefix("www.") == b.lower().removeprefix("www.")


async def safe_get(client: httpx.AsyncClient, url: Any, *, max_redirects: int = 5, **kwargs: Any) -> HttpResult:
    """GET following redirects only within the host in scope.

    A redirect elsewhere is returned as is (3xx + Location): following it would scan third parties or let the
    target steer the scanner towards internal services.
    """
    current = httpx.URL(str(url))
    origin = current.host
    result = await bounded_request(client, "GET", current, **kwargs)
    for _ in range(max_redirects):
        location = result.headers.get("location")
        if result.status not in (301, 302, 303, 307, 308) or not location:
            break
        try:
            nxt = current.join(location)
        except (httpx.InvalidURL, ValueError):
            break
        if nxt.scheme not in ("http", "https") or not same_site(nxt.host, origin):
            break
        current = nxt
        result = await bounded_request(client, "GET", current, **kwargs)
    return result


# ---------------------------------------------------------------------
# Engine outcome
# ---------------------------------------------------------------------

@dataclass
class EngineStatus:
    """What an engine really did. Goes to summary["engine_status"][engine]; anything but "ok" is shown to the user."""

    status: str = "ok"            # ok | partial | failed | skipped
    reason: str = ""
    findings: int = 0
    notes: List[str] = field(default_factory=list)

    def degrade(self, status: str, reason: str) -> None:
        rank = {"ok": 0, "partial": 1, "skipped": 2, "failed": 3}
        if rank[status] > rank[self.status]:
            self.status = status
        if reason and reason not in self.notes:
            self.notes.append(reason)
            self.reason = "; ".join(self.notes)[:600]

    def as_dict(self) -> Dict[str, Any]:
        return {"status": self.status, "reason": self.reason, "findings": self.findings}
