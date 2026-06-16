from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Architecture:
    name: str
    endian: str | None
    qemu: str
    sample_binary: Path
    file_output: str


@dataclass(frozen=True)
class WebService:
    path: Path
    name: str
    file_output: str
    guessed_args: list[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    rootfs: Path
    architecture: Architecture | None
    web_services: list[WebService]
    web_roots: list[Path]
    startup_hits: list[tuple[Path, str]]
