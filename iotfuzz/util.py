from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any


class ToolError(RuntimeError):
    pass


def require_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise ToolError(f"Required tool not found in PATH: {name}")
    return path


def run(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
    )


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def read_text_lossy(path: Path, limit: int = 512_000) -> str:
    data = path.read_bytes()[:limit]
    return data.decode("utf-8", errors="ignore")


def make_executable(path: Path) -> None:
    path.chmod(path.stat().st_mode | 0o111)
