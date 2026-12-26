"""Verified downloads: every file fetched for execution or parsing is pinned to a version and to its SHA-256."""

import hashlib
import os
import uuid
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

import httpx

MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024

# Reviewed releases. "sha256" holds the digests published by GitHub for that release on 2026-12-24: a release
# replaced upstream after that date does not install. A tag chosen through the environment variable is checked
# against the digest that GitHub publishes for it.
PINNED_RELEASES: Dict[str, Dict[str, object]] = {
    "Pennyw0rth/NetExec": {
        "env": "URIELSCAN_NETEXEC_VERSION",
        "tag": "v1.5.0",
        "sha256": {
            "nxc-macOS-latest.zip": "f7b28ef2f54319af4e1d5e6aca6f410594b8ab87eeb9fb92cb35e9936a7da2cf",
            "nxc-ubuntu-latest.zip": "80637865edda155579ee12643134387b252b1370666af966555ff6760ff8bc4e",
            "nxc-windows-latest.zip": "4b5aa774fb28c2dff7280a51425715080f5682d432c5147a142392934ded4cbb",
        },
    },
    "SpecterOps/AzureHound": {
        "env": "URIELSCAN_AZUREHOUND_VERSION",
        "tag": "v3.1.6",
        "sha256": {
            "AzureHound_v3.1.6_darwin_amd64.zip": "6585fc10d5ff9661ec70c44c9a72afd9be857afcc4e1f6eb8d0bb74a135e05c9",
            "AzureHound_v3.1.6_darwin_arm64.zip": "6d5f3cf2172beff4389e2990034fffff9a0c91adc3de5ca58f3f4c6b466a19b1",
            "AzureHound_v3.1.6_linux_amd64.zip": "42a374587947aaeee82753a57b8940bba342886bbb182bb930c5b33f8960a037",
            "AzureHound_v3.1.6_linux_arm64.zip": "9c0d9a630ff4700265d75a2912b2cacfb438305b3d2bf2efd707ced9551b167d",
            "AzureHound_v3.1.6_windows_amd64.zip": "17f1a9d742c7b1c5038259f237c16e219a1c7ee049c4a8cc74eef35e08f21d39",
            "AzureHound_v3.1.6_windows_arm64.zip": "fe5a574a580bf933da44689a5359f426b8bfbff1c501f3497b02927992ad2d75",
        },
    },
    "projectdiscovery/subfinder": {
        "env": "URIELSCAN_SUBFINDER_VERSION",
        "tag": "v2.17.0",
        "sha256": {
            "subfinder_2.17.0_linux_amd64.zip": "a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37",
            "subfinder_2.17.0_linux_arm64.zip": "24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190",
            "subfinder_2.17.0_macOS_amd64.zip": "75bf5990b409c6fd1116c81cd64fbdfd2cfd5bfb1f43542035b42344cb9fdffa",
            "subfinder_2.17.0_macOS_arm64.zip": "012d6ff91ef932ac6d1a321fb5735cf1412168d163e6adbc6cbe5fc42fe03c3b",
            "subfinder_2.17.0_windows_amd64.zip": "a3fd612928d591fb31c1e59a2e06055e364421ba32251e553073f5673a2d3103",
            "subfinder_2.17.0_windows_arm64.zip": "579f8dc7b5bb3da01672fb8b48ba1c232002fe20d1f22d3ddf4b952790f65fe9",
        },
    },
    "projectdiscovery/httpx": {
        "env": "URIELSCAN_HTTPX_VERSION",
        "tag": "v1.13.1",
        "sha256": {
            "httpx_1.13.1_linux_amd64.zip": "04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866",
            "httpx_1.13.1_linux_arm64.zip": "b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91",
            "httpx_1.13.1_macOS_amd64.zip": "bbd19f58af9a77f285a4792a2d45d5931f572616f912b6b213820549f989f337",
            "httpx_1.13.1_macOS_arm64.zip": "9c4a98da3f6120cd0ad5f996df7830fd3b57378a03c22b718598976b0c88906f",
            "httpx_1.13.1_windows_amd64.zip": "fcc86df0f8d72e98c9e14f2c43f8022f947edf08e90885124b1af04add69605e",
        },
    },
    "epi052/feroxbuster": {
        "env": "URIELSCAN_FEROXBUSTER_VERSION",
        "tag": "v2.14.0",
        "sha256": {
            "aarch64-linux-feroxbuster.zip": "8b3c30a2baf249963331ac1f9417e44eeadc00774b127e2452786a4f32a9a7ea",
            "aarch64-macos-feroxbuster.zip": "54d4800140619b9b7262095d4a04fa108dd56582005f918d45e5d9caff2c5f38",
            "x86_64-linux-feroxbuster.zip": "8eab53f2506d26d2a79a394c87e591a6469fd2e3dfc8af3b8c94e3f93f970a0c",
            "x86_64-macos-feroxbuster.zip": "2167c88a3d63f5091d8f2938e3f110db96334402669cfb0bdd45fd0b89ca0449",
            "x86_64-windows-feroxbuster.exe.zip": "a0619feef7de06e25bde4c67ae85227c16afb4d4df43bb57230205219536120a",
        },
    },
}


async def download_verified(url: str, dest: Path, sha256: str, *, timeout: float = 300.0) -> None:
    """Stream ``url`` to ``dest``; the file appears under its final name only if the digest matches."""
    wanted = (sha256 or "").strip().lower().removeprefix("sha256:")
    if len(wanted) != 64:
        raise RuntimeError(f"Nessun digest SHA-256 pubblicato per {url}: download rifiutato.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{uuid.uuid4().hex[:8]}.part")
    digest, size = hashlib.sha256(), 0
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=20.0), follow_redirects=True) as client:
            async with client.stream("GET", url, headers={"User-Agent": "UrielScan-Installer/1.0"}) as resp:
                if resp.status_code != 200:
                    raise RuntimeError(f"HTTP {resp.status_code} downloading {url}")
                with open(tmp, "wb") as fh:
                    async for chunk in resp.aiter_bytes(131072):
                        size += len(chunk)
                        if size > MAX_DOWNLOAD_BYTES:
                            raise RuntimeError(f"Download troppo grande: {url}")
                        digest.update(chunk)
                        fh.write(chunk)
        if digest.hexdigest() != wanted:
            raise RuntimeError(f"Digest SHA-256 non corrispondente per {dest.name}: file scartato, installazione annullata.")
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)


async def download_release_asset(
    repo: str, pick: Callable[[List[str]], Optional[str]], dest_dir: Path, *, timeout: float = 600.0
) -> Tuple[str, Path]:
    """Download the asset chosen by ``pick(names)`` from the pinned release. Returns (tag, file)."""
    pin = PINNED_RELEASES[repo]
    known: Dict[str, str] = pin["sha256"]  # type: ignore[assignment]
    tag = os.environ.get(str(pin["env"]), "").strip() or str(pin["tag"])
    if tag == pin["tag"]:
        digests = known
    else:
        async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
            resp = await client.get(
                f"https://api.github.com/repos/{repo}/releases/tags/{tag}", headers={"User-Agent": "UrielScan-Installer/1.0"}
            )
        if resp.status_code != 200:
            raise RuntimeError(f"Release {repo} {tag} non trovata (HTTP {resp.status_code}).")
        digests = {str(a.get("name")): str(a.get("digest") or "") for a in resp.json().get("assets") or []}
    name = pick(sorted(digests))
    if not name or "/" in name or "\\" in name:
        raise RuntimeError(f"Nessun binario {repo} {tag} per questo sistema operativo.")
    dest = dest_dir / name
    await download_verified(f"https://github.com/{repo}/releases/download/{tag}/{name}", dest, digests[name], timeout=timeout)
    return tag, dest
