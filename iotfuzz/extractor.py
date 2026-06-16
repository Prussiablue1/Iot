from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

from .util import require_tool, run, write_json


def firmware_name(firmware: Path) -> str:
    stem = firmware.name
    for suffix in firmware.suffixes:
        stem = stem.removesuffix(suffix)
    return stem or firmware.stem


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_firmware(firmware: Path, out_dir: Path | None = None, force: bool = False) -> Path:
    require_tool("binwalk")
    firmware = firmware.resolve()
    if not firmware.exists():
        raise FileNotFoundError(firmware)

    out_dir = (out_dir or Path("firmware/extracted") / firmware_name(firmware)).resolve()
    if out_dir.exists() and force:
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    run(["binwalk", "-Me", str(firmware), "-C", str(out_dir)], check=True)

    manifest = {
        "firmware": str(firmware),
        "sha256": sha256_file(firmware),
        "output": str(out_dir),
        "rootfs_candidates": [str(p) for p in find_rootfs_candidates(out_dir)],
    }
    write_json(out_dir / "extract_manifest.json", manifest)
    return out_dir


def find_rootfs_candidates(base: Path) -> list[Path]:
    names = {"squashfs-root", "ubifs-root", "cpio-root", "rootfs"}
    candidates: list[Path] = []
    for path in base.rglob("*"):
        if path.is_dir() and path.name in names and looks_like_rootfs(path):
            candidates.append(path.resolve())
    for path in base.rglob("bin"):
        parent = path.parent
        if looks_like_rootfs(parent):
            candidates.append(parent.resolve())
    return sorted(set(candidates), key=lambda p: (len(p.parts), str(p)))


def looks_like_rootfs(path: Path) -> bool:
    return (path / "bin").exists() and ((path / "etc").exists() or (path / "sbin").exists())


def find_squashfs_images(base: Path) -> list[Path]:
    return sorted((p.resolve() for p in base.rglob("*.squashfs") if p.is_file()), key=str)


def find_sasquatch() -> str | None:
    candidates = [
        shutil.which("sasquatch"),
        str(Path.home() / "tools" / "sasquatch" / "squashfs4.3" / "squashfs-tools" / "sasquatch"),
        str(Path.home() / "tools" / "sasquatch" / "sasquatch"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return candidate
    return None


def extract_with_sasquatch(squashfs: Path, out_dir: Path) -> Path:
    sasquatch = find_sasquatch()
    if not sasquatch:
        raise RuntimeError("No rootfs found and sasquatch is not installed.")
    out_dir = out_dir.resolve()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    run([sasquatch, "-d", str(out_dir), str(squashfs.resolve())], check=True)
    return out_dir
