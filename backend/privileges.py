"""Raw network access for Nmap without running as root (Linux).

SYN scans, UDP scans and OS detection need CAP_NET_RAW. systemd gives it to the service (AmbientCapabilities in
the unit written by install.sh), and every program the service starts would inherit it. So it is withdrawn from
child processes at startup, and given back only to the ones started with ``run_process(raw_network=True)``.
"""

import os
import sys

CAP_NET_RAW = 13
_PR_CAP_AMBIENT = 47
_AMBIENT_RAISE = 2
_AMBIENT_CLEAR_ALL = 4

_libc = None
if sys.platform.startswith("linux"):
    try:
        import ctypes

        _libc = ctypes.CDLL(None, use_errno=True)
    except (ImportError, OSError):
        pass


def _ambient(operation: int, capability: int = 0) -> bool:
    if _libc is None:
        return False
    args = (ctypes.c_ulong(v) for v in (operation, capability, 0, 0))
    return _libc.prctl(_PR_CAP_AMBIENT, *args) == 0


def withdraw_from_children() -> None:
    """Call before any thread starts: the setting is per thread, and new threads copy it."""
    _ambient(_AMBIENT_CLEAR_ALL)


def raw_network_available() -> bool:
    """True when this process is not root but can hand CAP_NET_RAW to a child."""
    if _libc is None or os.geteuid() == 0:
        return False
    try:
        with open("/proc/self/status", encoding="ascii", errors="replace") as fh:
            caps = {k: int(v, 16) for k, _, v in (line.partition(":") for line in fh) if k in ("CapPrm", "CapInh")}
    except (OSError, ValueError):
        return False
    return all(caps.get(k, 0) >> CAP_NET_RAW & 1 for k in ("CapPrm", "CapInh"))


def grant_raw_network() -> None:
    """Runs in the child, between fork and exec."""
    _ambient(_AMBIENT_RAISE, CAP_NET_RAW)
