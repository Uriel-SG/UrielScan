"""Encryption at rest for secrets stored in SQLite (cloud credentials, AI key, TOTP seeds, webhook URL).

Format ``v2:`` is AES-256-GCM. ``v1:`` (SHA-256-CTR + HMAC) is still readable so that
credentials saved by earlier releases keep working; it is never written any more.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
KEY_PATH = DATA_DIR / ".cloud_key"

SETTING_PREFIX = "enc:"
_KEY_LOCK = threading.Lock()


class SecretKeyError(RuntimeError):
    """The key file exists but is unusable. Never overwrite it: that would destroy every stored secret."""


def write_private_file(path: Path, data: bytes) -> None:
    """Create a file that is owner-only from the first byte (no chmod-after-write window)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _master_key(path: Optional[Path] = None) -> bytes:
    key_path = path or KEY_PATH
    with _KEY_LOCK:
        if not key_path.is_file():
            try:
                write_private_file(key_path, secrets.token_bytes(32))
            except FileExistsError:
                pass
        raw = key_path.read_bytes()
    if len(raw) != 32:
        raise SecretKeyError(
            f"{key_path} is corrupted ({len(raw)} bytes instead of 32). Restore it from a backup; "
            "delete it only if you accept re-entering every stored credential."
        )
    return raw


def _subkey(label: bytes, path: Optional[Path] = None) -> bytes:
    return hmac.new(_master_key(path), label, hashlib.sha256).digest()


def encrypt_text(plaintext: str) -> str:
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(_subkey(b"urielscan-aesgcm-v2")).encrypt(nonce, plaintext.encode("utf-8"), b"urielscan")
    return "v2:" + base64.urlsafe_b64encode(nonce + sealed).decode("ascii")


def _decrypt_v1(raw: bytes) -> Optional[bytes]:
    if len(raw) < 48:
        return None
    nonce, tag, ciphertext = raw[:16], raw[16:48], raw[48:]
    expected = hmac.new(_subkey(b"urielscan-cloud-mac-v1"), nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        return None
    enc_key = _subkey(b"urielscan-cloud-enc-v1")
    stream = bytearray()
    counter = 0
    while len(stream) < len(ciphertext):
        stream.extend(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


def decrypt_text(token: Optional[str]) -> Optional[str]:
    """Return the plaintext, or None when the token is malformed, tampered with or sealed by another key."""
    tok = str(token or "")
    try:
        if tok.startswith("v2:"):
            raw = base64.urlsafe_b64decode(tok[3:].encode("ascii"))
            plain = AESGCM(_subkey(b"urielscan-aesgcm-v2")).decrypt(raw[:12], raw[12:], b"urielscan")
        elif tok.startswith("v1:"):
            maybe = _decrypt_v1(base64.urlsafe_b64decode(tok[3:].encode("ascii")))
            if maybe is None:
                return None
            plain = maybe
        else:
            return None
        return plain.decode("utf-8")
    except (InvalidTag, ValueError):
        return None


def encrypt_json(obj: Dict[str, Any]) -> str:
    return encrypt_text(json.dumps(obj or {}, separators=(",", ":"), ensure_ascii=False))


def decrypt_json(token: Optional[str]) -> Dict[str, Any]:
    plain = decrypt_text(token)
    if plain is None:
        return {}
    try:
        obj = json.loads(plain)
    except ValueError:
        return {}
    return obj if isinstance(obj, dict) else {}


def seal_value(value: str) -> str:
    """Encrypt a value kept in a column that may also hold legacy cleartext."""
    if not value or value.startswith(SETTING_PREFIX):
        return value
    return SETTING_PREFIX + encrypt_text(value)


def open_value(value: Optional[str]) -> str:
    """Inverse of seal_value; cleartext written by earlier releases is returned unchanged."""
    val = str(value or "")
    if not val.startswith(SETTING_PREFIX):
        return val
    return decrypt_text(val[len(SETTING_PREFIX):]) or ""
