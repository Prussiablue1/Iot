from __future__ import annotations

import hashlib
import re
from pathlib import Path


def summarize_crashes(crash_dir: Path) -> list[dict[str, str | int]]:
    crash_dir = crash_dir.resolve()
    if not crash_dir.exists():
        return []
    rows = []
    for path in sorted(crash_dir.rglob("*")):
        if not path.is_file():
            continue
        data = path.read_bytes()
        rows.append(
            {
                "path": str(path),
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return rows


def summarize_http_cases(case_dir: Path) -> dict:
    case_dir = case_dir.resolve()
    rows = []
    status_counts: dict[str, int] = {}
    response_hashes: dict[str, int] = {}
    action_counts: dict[str, int] = {}

    for request_path in sorted(case_dir.glob("*.http")):
        response_path = request_path.with_suffix(".response")
        request = request_path.read_bytes()
        response = response_path.read_bytes() if response_path.exists() else b""
        status = parse_http_status(response) or "no-response"
        action = parse_soap_action(request) or parse_request_target(request) or "unknown"
        digest = hashlib.sha256(response[:4096]).hexdigest()[:16] if response else "empty"

        status_counts[status] = status_counts.get(status, 0) + 1
        response_hashes[digest] = response_hashes.get(digest, 0) + 1
        action_counts[action] = action_counts.get(action, 0) + 1
        rows.append(
            {
                "request": str(request_path),
                "response": str(response_path) if response_path.exists() else None,
                "status": status,
                "soap_action": action,
                "response_len": len(response),
                "response_hash": digest,
            }
        )

    return {
        "case_dir": str(case_dir),
        "total": len(rows),
        "status_counts": dict(sorted(status_counts.items())),
        "top_response_hashes": sorted(response_hashes.items(), key=lambda kv: kv[1], reverse=True)[:20],
        "top_actions": sorted(action_counts.items(), key=lambda kv: kv[1], reverse=True)[:20],
        "cases": rows,
    }


def parse_http_status(response: bytes) -> str | None:
    first = response.split(b"\r\n", 1)[0].decode("latin1", errors="ignore")
    parts = first.split()
    if len(parts) >= 2 and parts[0].startswith("HTTP/"):
        return parts[1]
    return None


def parse_soap_action(request: bytes) -> str | None:
    text = request.decode("latin1", errors="ignore")
    match = re.search(r"^SOAPAction:\s*\"?([^\"\r\n]+)", text, flags=re.IGNORECASE | re.MULTILINE)
    if not match:
        return None
    return match.group(1).rstrip("/").rsplit("/", 1)[-1]


def parse_request_target(request: bytes) -> str | None:
    first = request.splitlines()[0].decode("latin1", errors="ignore") if request else ""
    parts = first.split()
    if len(parts) >= 2:
        return parts[1]
    return None
