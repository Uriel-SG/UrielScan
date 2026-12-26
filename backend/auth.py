import os
import json
import time
import base64
import struct
import hmac
import hashlib
import secrets
import threading
import urllib.parse
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

import qrcode
import qrcode.image.svg

from backend.crypto import write_private_file

_BASE_DIR = Path(__file__).resolve().parent.parent


def _load_or_create_session_secret() -> str:
    env_secret = os.getenv("URIELSCAN_SESSION_SECRET", "").strip()
    if env_secret:
        return env_secret

    db_override = os.getenv("URIELSCAN_DB_PATH", "").strip()
    if db_override:
        secret_file = Path(db_override).resolve().with_suffix(".secret")
    else:
        secret_file = _BASE_DIR / "data" / ".session_secret"

    generated = secrets.token_hex(32)
    try:
        if secret_file.is_file():
            existing = secret_file.read_text(encoding="utf-8").strip()
            if len(existing) >= 32:
                return existing
            secret_file.unlink()
        write_private_file(secret_file, generated.encode("ascii"))
    except OSError as exc:
        print(f"[AUTH] Session secret not persisted ({exc}): sessions will end when the server restarts.")
    return generated


SESSION_SECRET = _load_or_create_session_secret()

_AUTH_LOCK = threading.Lock()
_FAILURES: Dict[str, List[float]] = {}
_KNOWN_CLIENTS: Dict[str, Dict[str, float]] = {}
_MAX_TRACKED_KEYS = 20_000
_KNOWN_CLIENT_TTL_SEC = 30 * 86400

SESSION_TTL_SEC = max(300, int(os.getenv("URIELSCAN_SESSION_TTL", "43200") or 43200))

# (max failures, window in seconds)
LIMIT_CLIENT_USER = (5, 60)      # one address guessing one account
LIMIT_CLIENT = (30, 300)         # one address spraying many accounts
LIMIT_USER = (60, 900)           # many addresses guessing one account
LIMIT_TOTP = (5, 300)            # second factor, counted per account whatever the address

PBKDF2_ITERATIONS = 600_000
_LEGACY_PBKDF2_ITERATIONS = 100_000


def _check(key: str, limit: Tuple[int, int]) -> Tuple[bool, int]:
    max_attempts, window = limit
    now = time.time()
    attempts = [t for t in _FAILURES.get(key, []) if now - t < window]
    if attempts:
        _FAILURES[key] = attempts
    else:
        _FAILURES.pop(key, None)
    if len(attempts) >= max_attempts:
        return False, max(1, int(window - (now - attempts[-max_attempts])))
    return True, 0


def _record(key: str) -> None:
    if key not in _FAILURES and len(_FAILURES) >= _MAX_TRACKED_KEYS:
        # Memory bound: forget the entries whose last failure is oldest
        for old in sorted(_FAILURES, key=lambda k: _FAILURES[k][-1])[: _MAX_TRACKED_KEYS // 10]:
            _FAILURES.pop(old, None)
    _FAILURES.setdefault(key, []).append(time.time())
    _FAILURES[key] = _FAILURES[key][-200:]


def _user_key(username: str) -> str:
    return hashlib.sha256(username.encode("utf-8", "replace")).hexdigest()[:24]


def check_login_allowed(client: str, username: str) -> Tuple[bool, int]:
    """Returns (allowed, retry_after_seconds)."""
    uk = _user_key(username)
    with _AUTH_LOCK:
        checks = [_check(f"cu:{client}:{uk}", LIMIT_CLIENT_USER), _check(f"c:{client}", LIMIT_CLIENT)]
        # The account-wide limit does not apply to addresses the user already signed in from:
        # otherwise anybody could lock the operator out by failing on purpose.
        if time.time() - _KNOWN_CLIENTS.get(uk, {}).get(client, 0) > _KNOWN_CLIENT_TTL_SEC:
            checks.append(_check(f"u:{uk}", LIMIT_USER))
    waits = [w for ok, w in checks if not ok]
    return (not waits, max(waits) if waits else 0)


def record_login_failure(client: str, username: str) -> None:
    uk = _user_key(username)
    with _AUTH_LOCK:
        for key in (f"cu:{client}:{uk}", f"c:{client}", f"u:{uk}"):
            _record(key)


def record_login_success(client: str, username: str) -> None:
    uk = _user_key(username)
    with _AUTH_LOCK:
        _FAILURES.pop(f"cu:{client}:{uk}", None)
        clients = _KNOWN_CLIENTS.setdefault(uk, {})
        clients[client] = time.time()
        while len(clients) > 50:
            clients.pop(min(clients, key=lambda c: clients[c]))


def check_totp_allowed(username: str) -> Tuple[bool, int]:
    with _AUTH_LOCK:
        return _check(f"t:{_user_key(username)}", LIMIT_TOTP)


def record_totp_failure(username: str) -> None:
    with _AUTH_LOCK:
        _record(f"t:{_user_key(username)}")


def clear_totp_failures(username: str) -> None:
    with _AUTH_LOCK:
        _FAILURES.pop(f"t:{_user_key(username)}", None)


def reset_rate_limits() -> None:
    with _AUTH_LOCK:
        _FAILURES.clear()


def revoke_session_token(token: str) -> None:
    from backend.database import add_revoked_token

    payload = verify_session_token(token, allow_temp=True)
    if payload and payload.get("jti"):
        add_revoked_token(str(payload["jti"]), int(payload.get("exp", int(time.time()) + SESSION_TTL_SEC)))


def _pbkdf2(password: str, salt: str, iterations: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations).hex()


def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
    """Generates a PBKDF2-HMAC-SHA256 password hash (work factor included) and its salt."""
    salt = salt or secrets.token_hex(16)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${_pbkdf2(password, salt, PBKDF2_ITERATIONS)}", salt


def verify_password(password: str, salt: str, password_hash: str) -> bool:
    """Verifies a password; hashes from earlier releases are bare hex with 100k iterations."""
    iterations, expected = _LEGACY_PBKDF2_ITERATIONS, password_hash or ""
    if expected.startswith("pbkdf2_sha256$"):
        try:
            _, raw_iterations, expected = expected.split("$", 2)
            iterations = int(raw_iterations)
        except ValueError:
            return False
    return hmac.compare_digest(_pbkdf2(password, salt, iterations), expected)


def password_needs_rehash(password_hash: str) -> bool:
    return not (password_hash or "").startswith(f"pbkdf2_sha256${PBKDF2_ITERATIONS}$")


_DUMMY_SALT = secrets.token_hex(16)
_DUMMY_HASH = f"pbkdf2_sha256${PBKDF2_ITERATIONS}${secrets.token_hex(32)}"


def burn_password_check(password: str) -> None:
    """Spend the same time as a real check so response times do not reveal which usernames exist."""
    verify_password(password, _DUMMY_SALT, _DUMMY_HASH)


def generate_totp_secret() -> str:
    """Generates a 160-bit (20 bytes) Base32 secret without '=' padding for RFC 6238 TOTP."""
    raw_bytes = secrets.token_bytes(20)
    return base64.b32encode(raw_bytes).decode("ascii").rstrip("=")


def get_otpauth_uri(username: str, secret: str, issuer: str = "UrielScan") -> str:
    """Constructs the standard otpauth:// URI recognized by all Authenticator apps."""
    label = urllib.parse.quote(f"{issuer}:{username}")
    iss = urllib.parse.quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={iss}&algorithm=SHA1&digits=6&period=30"


def generate_totp_code(secret: str, time_step: Optional[int] = None, interval: int = 30, digits: int = 6) -> str:
    """Calculates standard RFC 6238 TOTP code for a given time step."""
    secret_clean = secret.strip().replace(" ", "").upper()
    missing_padding = len(secret_clean) % 8
    if missing_padding != 0:
        secret_clean += "=" * (8 - missing_padding)
    key = base64.b32decode(secret_clean, casefold=True)

    if time_step is None:
        time_step = int(time.time()) // interval

    msg = struct.pack(">Q", time_step)
    h = hmac.new(key, msg, hashlib.sha1).digest()

    offset = h[-1] & 0x0F
    code_int = (
        ((h[offset] & 0x7F) << 24)
        | ((h[offset + 1] & 0xFF) << 16)
        | ((h[offset + 2] & 0xFF) << 8)
        | (h[offset + 3] & 0xFF)
    ) % (10 ** digits)
    return str(code_int).zfill(digits)


def match_totp_step(secret: str, code: str, window: int = 1, interval: int = 30) -> Optional[int]:
    """Return the time step a 6-digit code belongs to (current +/- window), or None if it is wrong."""
    if not secret or not code:
        return None
    code_str = str(code).strip()
    if len(code_str) != 6 or not (code_str.isascii() and code_str.isdigit()):
        return None

    current_step = int(time.time()) // interval
    for step in range(current_step - window, current_step + window + 1):
        if hmac.compare_digest(generate_totp_code(secret, time_step=step, interval=interval), code_str):
            return step
    return None


def verify_totp_code(secret: str, code: str, window: int = 1, interval: int = 30) -> bool:
    return match_totp_step(secret, code, window=window, interval=interval) is not None


def generate_qr_svg_data_uri(otpauth_uri: str) -> str:
    """Generates an inline SVG Data URI for the TOTP otpauth URI without external OS dependencies."""
    factory = qrcode.image.svg.SvgPathImage
    img = qrcode.make(otpauth_uri, image_factory=factory)
    svg_bytes = img.to_string()
    b64 = base64.b64encode(svg_bytes).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


def create_session_token(
    username: str,
    role: str,
    expires_in_seconds: int = SESSION_TTL_SEC,
    is_temp: bool = False,
    token_version: int = 0,
) -> str:
    """Creates a HMAC-SHA256 signed session token, tied to the account's current token_version."""
    payload = {
        "sub": username,
        "role": role,
        "temp": bool(is_temp),
        "tv": int(token_version or 0),
        "jti": secrets.token_hex(12),
        "exp": int(time.time()) + expires_in_seconds,
        "iat": int(time.time())
    }
    payload_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    p_b64 = base64.urlsafe_b64encode(payload_json).decode("ascii").rstrip("=")
    sig = hmac.new(SESSION_SECRET.encode("utf-8"), p_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{p_b64}.{sig}"


def verify_session_token(token: str, allow_temp: bool = False) -> Optional[Dict[str, Any]]:
    """Validates and decodes a signed session token. Rejects temp 2FA tokens unless allow_temp=True."""
    try:
        parts = token.split(".")
        if len(parts) != 2:
            return None
        p_b64, sig = parts
        expected_sig = hmac.new(SESSION_SECRET.encode("utf-8"), p_b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, sig):
            return None

        padded = p_b64 + "=" * ((4 - len(p_b64) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if payload.get("exp", 0) < int(time.time()):
            return None
        if payload.get("temp") and not allow_temp:
            return None
        jti = payload.get("jti")
        if jti:
            from backend.database import is_token_revoked

            if is_token_revoked(str(jti)):
                return None
        return payload
    except Exception:
        return None

