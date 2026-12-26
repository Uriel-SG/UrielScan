"""Engine provisioning helpers: verified downloads, safe archive extraction, cached version probes."""

import hashlib
import os
import posixpath
import re
import tarfile
import uuid
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx

_MAX_MEMBERS = 100_000
_MAX_UNPACKED_BYTES = 3 * 1024 ** 3
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _check_limits(count: int, total: int) -> None:
    if count > _MAX_MEMBERS or total > _MAX_UNPACKED_BYTES:
        raise ValueError("Unsafe archive blocked: too many or too large members.")


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.infolist()
        _check_limits(len(members), sum(m.file_size for m in members))
        for member in members:
            target = (dest_root / member.filename).resolve()
            if not (target == dest_root or str(target).startswith(str(dest_root) + os.sep)):
                raise ValueError(f"Unsafe ZIP path blocked: {member.filename}")
        zf.extractall(dest_root)


def _escapes(path: str) -> bool:
    norm = posixpath.normpath(path)
    return posixpath.isabs(path) or bool(re.match(r"^[A-Za-z]:", path)) or norm == ".." or norm.startswith("../")


def safe_extract_tar(tar_path: Path, dest_dir: Path) -> None:
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "r:*") as tf:
        members = tf.getmembers()
        _check_limits(len(members), sum(m.size for m in members))
        symlinks = {posixpath.normpath(m.name) for m in members if m.issym()}

        def through_symlink(path: str) -> bool:
            # "x -> ." followed by "y -> x/.." looks harmless on paper and leaves the folder on disk:
            # a path that continues past a link of the archive is never needed, so it is refused.
            walked: List[str] = []
            for part in [p for p in path.replace("\\", "/").split("/") if p]:
                if posixpath.normpath("/".join(walked) or ".") in symlinks:
                    return True
                walked.append(part)
            return False

        for member in members:
            if not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
                raise ValueError(f"Unsafe TAR member type blocked: {member.name}")
            if _escapes(member.name.replace("\\", "/")) or through_symlink(member.name):
                raise ValueError(f"Unsafe TAR path blocked: {member.name}")
            if member.issym() or member.islnk():
                # Symlinks are relative to their own folder, hard links to the archive root
                base = posixpath.dirname(member.name) if member.issym() else ""
                link = member.linkname.replace("\\", "/")
                joined = f"{base}/{link}" if base else link
                if posixpath.isabs(link) or _escapes(joined) or through_symlink(joined):
                    raise ValueError(f"Unsafe TAR link target blocked: {member.linkname}")
            member.mode = (member.mode or 0o644) & 0o755
        if hasattr(tarfile, "data_filter"):
            tf.extractall(dest_root, filter="data")
        else:
            tf.extractall(dest_root)


async def stream_download(
    url: str,
    dest_path: Path,
    timeout: float = 180.0,
    user_agent: str = "UrielScan-Installer/1.0",
    expected_sha256: Optional[str] = None,
    max_bytes: int = 2 * 1024 ** 3,
) -> None:
    """Download to dest_path. With expected_sha256 the file only appears there if the digest matches."""
    if expected_sha256 is not None and not _SHA256_RE.match(expected_sha256.lower()):
        raise ValueError("Invalid SHA-256 digest: download refused.")
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    # Private temporary name: two installs of the same engine must not write the same file
    part_path = dest_path.with_name(f"{dest_path.name}.{uuid.uuid4().hex[:8]}.part")
    digest = hashlib.sha256()
    size = 0
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=20.0), follow_redirects=True) as client:
            async with client.stream("GET", url, headers={"User-Agent": user_agent}) as resp:
                if resp.status_code != 200:
                    raise RuntimeError(f"HTTP {resp.status_code} downloading {url}")
                with open(part_path, "wb") as fh:
                    async for chunk in resp.aiter_bytes(chunk_size=131072):
                        size += len(chunk)
                        if size > max_bytes:
                            raise RuntimeError(f"Download larger than {max_bytes} bytes refused: {url}")
                        digest.update(chunk)
                        fh.write(chunk)
        if expected_sha256 is not None and digest.hexdigest() != expected_sha256.lower():
            raise RuntimeError(
                f"SHA-256 mismatch for {url}: expected {expected_sha256.lower()}, got {digest.hexdigest()}. File discarded."
            )
        os.replace(part_path, dest_path)
    finally:
        part_path.unlink(missing_ok=True)


def github_asset_sha256(asset: Dict[str, Any]) -> str:
    """SHA-256 GitHub publishes for a release asset. Raises if absent: an unverifiable binary is not installed."""
    algo, _, value = str(asset.get("digest") or "").partition(":")
    if algo.lower() != "sha256" or not _SHA256_RE.match(value.lower()):
        raise RuntimeError(f"No SHA-256 published for {asset.get('name')}: automatic install refused.")
    return value.lower()


_VERSION_CACHE: Dict[Tuple[str, str], Tuple[Tuple[int, int], Any]] = {}


def cached_probe(kind: str, binary: str, compute: Callable[[], Any]) -> Any:
    """Result of an expensive "run it and ask" probe, reused until the binary itself changes.

    Keyed on mtime and size, so an install or upgrade invalidates it. Empty results are not cached.
    """
    try:
        st = os.stat(binary)
    except OSError:
        return compute()
    stamp = (st.st_mtime_ns, st.st_size)
    hit = _VERSION_CACHE.get((kind, binary))
    if hit and hit[0] == stamp:
        return hit[1]
    value = compute()
    if value:
        _VERSION_CACHE[(kind, binary)] = (stamp, value)
    return value
