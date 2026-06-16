from __future__ import annotations

import hashlib
import base64
import random
import shutil
import socket
import time
from dataclasses import dataclass
from pathlib import Path

from .util import write_json

TEXT_EXTS = {
    ".css",
    ".gif",
    ".htm",
    ".html",
    ".jpg",
    ".jpeg",
    ".js",
    ".png",
    ".txt",
    ".xml",
}

RISKY_EXTS = {".php", ".cgi", ".sgi"}


@dataclass
class FuzzStats:
    sent: int = 0
    ok: int = 0
    timeouts: int = 0
    connection_errors: int = 0
    crashes: int = 0
    health_check_failures: int = 0


def filter_seed_files(seed_dir: Path, mode: str = "static") -> list[Path]:
    seeds = sorted(p for p in seed_dir.rglob("*.http") if p.is_file())
    if mode == "all":
        return seeds
    if mode == "hnap":
        return [p for p in seeds if p.name.startswith("hnap_")]
    if mode == "danger":
        return [p for p in seeds if p.name.startswith("danger_")]
    if mode == "static":
        return [p for p in seeds if seed_looks_static(p)]
    if mode == "dynamic":
        return [p for p in seeds if not seed_looks_static(p) and not p.name.startswith("hnap_")]
    raise ValueError(f"Unknown seed filter mode: {mode}")


def seed_looks_static(path: Path) -> bool:
    request = path.read_bytes()[:512].decode("latin1", errors="ignore")
    first = request.splitlines()[0] if request.splitlines() else ""
    parts = first.split()
    if len(parts) < 2:
        return False
    target = parts[1].split("?", 1)[0].lower()
    suffix = Path(target).suffix
    if suffix in RISKY_EXTS:
        return False
    return suffix in TEXT_EXTS


def mutate_http_payload(data: bytes, rng: random.Random) -> bytes:
    if not data:
        return data
    mutations = http_mutation_values(rng)
    split = split_http_message(data)
    if split is not None:
        head, marker, body = split
        request_line = head.splitlines()[0] if head.splitlines() else b""
        if request_line.startswith(b"POST ") or request_line.startswith(b"PUT "):
            mutated_body = mutate_http_body(body, rng)
            if mutated_body != body:
                return update_content_length(head, len(mutated_body)) + marker + mutated_body

    lines = data.split(b"\r\n")
    if lines and b" " in lines[0]:
        parts = lines[0].split(b" ")
        if len(parts) >= 2:
            target = parts[1]
            sep = b"&" if b"?" in target else b"?"
            parts[1] = target + sep + b"iotfuzz=" + rng.choice(mutations)
            lines[0] = b" ".join(parts)
            return b"\r\n".join(lines)

    idx = rng.randrange(len(data))
    return data[:idx] + rng.choice(mutations) + data[idx:]


def http_mutation_values(rng: random.Random) -> list[bytes]:
    return [
        b"A" * rng.randint(64, 8192),
        b"%s" * rng.randint(8, 512),
        b"../" * rng.randint(4, 256),
        b"%00" * rng.randint(4, 256),
        b"\x00" * rng.randint(8, 1024),
        b"\xff" * rng.randint(8, 4096),
        b"FUZZ=" + b"B" * rng.randint(32, 4096),
        b"<" + b"C" * rng.randint(32, 2048) + b">",
        b"$(reboot);" + b"D" * rng.randint(16, 512),
    ]


def mutate_http_body(body: bytes, rng: random.Random) -> bytes:
    mutations = http_mutation_values(rng)
    if not body:
        return rng.choice(mutations)

    if b"=" in body and (b"&" in body or len(body) < 4096):
        fields = body.split(b"&")
        idx = rng.randrange(len(fields))
        field = fields[idx]
        if b"=" in field:
            key, _value = field.split(b"=", 1)
            fields[idx] = key + b"=" + rng.choice(mutations)
        else:
            fields[idx] = field + b"=" + rng.choice(mutations)
        if rng.random() < 0.25:
            fields.append(b"iotfuzz=" + rng.choice(mutations))
        return b"&".join(fields)

    idx = rng.randrange(len(body))
    return body[:idx] + rng.choice(mutations) + body[idx:]


def mutate_hnap_payload(data: bytes, rng: random.Random) -> bytes:
    split = split_http_message(data)
    if split is None:
        return mutate_http_payload(data, rng)

    head, marker, body = split
    if not body:
        return mutate_http_payload(data, rng)

    mutations = [
        b"A" * rng.randint(64, 4096),
        b"%s" * rng.randint(16, 256),
        b"../" * rng.randint(8, 128),
        b"%00" * rng.randint(8, 128),
        b"\xff" * rng.randint(16, 1024),
        b"<iotfuzz>" + b"B" * rng.randint(32, 2048) + b"</iotfuzz>",
        b"<![CDATA[" + b"C" * rng.randint(32, 2048) + b"]]>",
    ]
    needle = b"/>"
    if needle in body:
        mutated = body.replace(needle, b">" + rng.choice(mutations) + b"</iotfuzz>", 1)
    else:
        idx = rng.randrange(len(body))
        mutated = body[:idx] + rng.choice(mutations) + body[idx:]
    return update_content_length(head, len(mutated)) + marker + mutated


def apply_request_headers(data: bytes, headers: list[tuple[str, str]]) -> bytes:
    if not headers:
        return data

    split = split_http_message(data)
    if split is None:
        return data

    head, marker, body = split
    newline = b"\r\n" if marker == b"\r\n\r\n" else b"\n"
    lines = head.split(newline)
    first, existing = lines[:1], lines[1:]
    replacements = {name.lower().encode("latin1"): value for name, value in headers}
    kept = []
    for line in existing:
        name = line.split(b":", 1)[0].strip().lower()
        if name not in replacements:
            kept.append(line)
    injected = [f"{name}: {value}".encode("latin1") for name, value in headers]
    return newline.join(first + kept + injected) + marker + body


def split_http_message(data: bytes) -> tuple[bytes, bytes, bytes] | None:
    for marker in (b"\r\n\r\n", b"\n\n"):
        if marker in data:
            head, body = data.split(marker, 1)
            return head, marker, body
    return None


def update_content_length(head: bytes, body_len: int) -> bytes:
    newline = b"\r\n" if b"\r\n" in head else b"\n"
    lines = head.split(newline)
    updated = []
    replaced = False
    for line in lines:
        if line.split(b":", 1)[0].strip().lower() == b"content-length":
            updated.append(f"Content-Length: {body_len}".encode("ascii"))
            replaced = True
        else:
            updated.append(line)
    if not replaced:
        updated.append(f"Content-Length: {body_len}".encode("ascii"))
    return newline.join(updated)


def send_payload(host: str, port: int, payload: bytes, timeout: float) -> tuple[str, bytes]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(payload)
            chunks = []
            deadline = time.time() + timeout
            while time.time() < deadline:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                if sum(len(c) for c in chunks) > 64 * 1024:
                    break
            return "ok", b"".join(chunks)
    except socket.timeout:
        return "timeout", b""
    except OSError as exc:
        return f"conn:{exc.__class__.__name__}", str(exc).encode()


def build_health_check_request(path: str, host: str) -> bytes:
    if not path.startswith("/"):
        path = "/" + path
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: iotfuzz-health\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")


def service_is_healthy(host: str, port: int, path: str, timeout: float) -> bool:
    status, response = send_payload(host, port, build_health_check_request(path, host), timeout)
    if status != "ok":
        return False
    code = parse_http_status(response)
    return code is not None and code[0] in {"2", "3", "4"}


def run_http_fuzz(
    seed_dir: Path,
    out_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8080,
    iterations: int = 1000,
    timeout: float = 1.0,
    mode: str = "static",
    mutate: bool = True,
    seed: int = 1337,
    sequential: bool = False,
    basic_auth: str | None = None,
    headers: list[str] | None = None,
    health_path: str | None = None,
    health_timeout: float | None = None,
    stop_on_crash: bool = False,
) -> dict:
    rng = random.Random(seed)
    seed_files = filter_seed_files(seed_dir, mode)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "interesting").mkdir(exist_ok=True)
    (out_dir / "timeouts").mkdir(exist_ok=True)
    (out_dir / "responses").mkdir(exist_ok=True)
    (out_dir / "crashes").mkdir(exist_ok=True)

    stats = FuzzStats()
    events = []
    status_codes: dict[str, int] = {}
    response_hashes: dict[str, int] = {}
    request_headers = parse_extra_headers(headers or [])
    if basic_auth:
        token = base64.b64encode(basic_auth.encode("utf-8")).decode("ascii")
        request_headers.append(("Authorization", f"Basic {token}"))

    for i in range(iterations):
        if not seed_files:
            break
        seed_path = seed_files[i % len(seed_files)] if sequential else rng.choice(seed_files)
        payload = seed_path.read_bytes()
        if mutate:
            payload = mutate_hnap_payload(payload, rng) if mode == "hnap" else mutate_http_payload(payload, rng)
        payload = apply_request_headers(payload, request_headers)

        status, response = send_payload(host, port, payload, timeout)
        stats.sent += 1
        event = {
            "iteration": i,
            "seed": str(seed_path),
            "status": status,
            "response_len": len(response),
        }

        if status == "ok":
            stats.ok += 1
            code = parse_http_status(response)
            if code:
                status_codes[code] = status_codes.get(code, 0) + 1
            digest = hashlib.sha256(response[:4096]).hexdigest()[:16] if response else "empty"
            response_hashes[digest] = response_hashes.get(digest, 0) + 1
            if b"500 " in response[:128] or b"Segmentation" in response:
                save_case(out_dir / "interesting", i, payload, response)
                events.append(event)
        elif status == "timeout":
            stats.timeouts += 1
            save_case(out_dir / "timeouts", i, payload, response)
            events.append(event)
            if health_path and not service_is_healthy(host, port, health_path, health_timeout or timeout):
                stats.crashes += 1
                stats.health_check_failures += 1
                event["crash_suspected"] = True
                event["health_path"] = health_path
                save_case(out_dir / "crashes", i, payload, response)
                if stop_on_crash:
                    break
        else:
            stats.connection_errors += 1
            save_case(out_dir / "interesting", i, payload, response)
            events.append(event)
            if health_path and not service_is_healthy(host, port, health_path, health_timeout or timeout):
                stats.crashes += 1
                stats.health_check_failures += 1
                event["crash_suspected"] = True
                event["health_path"] = health_path
                save_case(out_dir / "crashes", i, payload, response)
                if stop_on_crash:
                    break

    summary = {
        "host": host,
        "port": port,
        "seed_dir": str(seed_dir),
        "mode": mode,
        "mutate": mutate,
        "sequential": sequential,
        "basic_auth": bool(basic_auth),
        "extra_headers": [name for name, _ in request_headers if name.lower() != "authorization"],
        "health_path": health_path,
        "health_timeout": health_timeout or timeout,
        "stop_on_crash": stop_on_crash,
        "iterations": iterations,
        "seed_files": len(seed_files),
        "stats": stats.__dict__,
        "status_codes": status_codes,
        "unique_response_prefixes": len(response_hashes),
        "top_response_prefixes": sorted(response_hashes.items(), key=lambda kv: kv[1], reverse=True)[:20],
        "events": events[:200],
    }
    write_json(out_dir / "summary.json", summary)
    return summary


def replay_http_case(
    request_path: Path,
    out_path: Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8080,
    timeout: float = 2.0,
    basic_auth: str | None = None,
    headers: list[str] | None = None,
    health_path: str | None = None,
    health_timeout: float | None = None,
) -> dict:
    request_headers = parse_extra_headers(headers or [])
    if basic_auth:
        token = base64.b64encode(basic_auth.encode("utf-8")).decode("ascii")
        request_headers.append(("Authorization", f"Basic {token}"))
    payload = apply_request_headers(request_path.read_bytes(), request_headers)
    status, response = send_payload(host, port, payload, timeout)
    healthy = None
    crash_suspected = False
    if health_path:
        healthy = service_is_healthy(host, port, health_path, health_timeout or timeout)
        crash_suspected = not healthy
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(response)
    return {
        "request": str(request_path),
        "status": status,
        "response_len": len(response),
        "http_status": parse_http_status(response),
        "response_path": str(out_path) if out_path else None,
        "health_path": health_path,
        "healthy": healthy,
        "crash_suspected": crash_suspected,
    }


def filter_live_http_seeds(
    seed_dir: Path,
    out_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8080,
    timeout: float = 1.0,
    mode: str = "dynamic",
    include_statuses: set[str] | None = None,
    exclude_statuses: set[str] | None = None,
    basic_auth: str | None = None,
    headers: list[str] | None = None,
    health_path: str | None = None,
    health_timeout: float | None = None,
    stop_on_crash: bool = False,
) -> dict:
    seed_files = filter_seed_files(seed_dir, mode)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "crashes").mkdir(exist_ok=True)
    include_statuses = include_statuses or set()
    exclude_statuses = exclude_statuses or {"404"}
    request_headers = parse_extra_headers(headers or [])
    if basic_auth:
        token = base64.b64encode(basic_auth.encode("utf-8")).decode("ascii")
        request_headers.append(("Authorization", f"Basic {token}"))

    rows = []
    status_counts: dict[str, int] = {}
    copied = 0
    crashes = 0
    for seed_path in seed_files:
        payload = apply_request_headers(seed_path.read_bytes(), request_headers)
        transport, response = send_payload(host, port, payload, timeout)
        http_status = parse_http_status(response) if transport == "ok" else transport
        http_status = http_status or "no-status"
        status_counts[http_status] = status_counts.get(http_status, 0) + 1
        crash_suspected = False
        if health_path and (transport != "ok" or http_status == "no-status"):
            crash_suspected = not service_is_healthy(host, port, health_path, health_timeout or timeout)
            if crash_suspected:
                crashes += 1
                save_case(out_dir / "crashes", len(rows), payload, response)
        is_http_response = http_status.isdigit() and len(http_status) == 3
        keep = http_status in include_statuses if include_statuses else is_http_response and http_status not in exclude_statuses
        copied_to = None
        if keep:
            copied_to = out_dir / seed_path.name
            shutil.copy2(seed_path, copied_to)
            copied += 1
        rows.append(
            {
                "seed": str(seed_path),
                "status": http_status,
                "response_len": len(response),
                "kept": keep,
                "crash_suspected": crash_suspected,
                "copied_to": str(copied_to) if copied_to else None,
            }
        )
        if crash_suspected and stop_on_crash:
            break

    summary = {
        "seed_dir": str(seed_dir),
        "out_dir": str(out_dir),
        "mode": mode,
        "total": len(seed_files),
        "probed": len(rows),
        "copied": copied,
        "crashes": crashes,
        "health_path": health_path,
        "status_counts": dict(sorted(status_counts.items())),
        "cases": rows,
    }
    write_json(out_dir / "filter_summary.json", summary)
    return summary


def parse_extra_headers(headers: list[str]) -> list[tuple[str, str]]:
    parsed = []
    for header in headers:
        if ":" not in header:
            raise ValueError(f"Header must be in 'Name: value' form: {header}")
        name, value = header.split(":", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"Header name is empty: {header}")
        parsed.append((name, value.strip()))
    return parsed


def save_case(out_dir: Path, iteration: int, payload: bytes, response: bytes) -> None:
    digest = hashlib.sha256(payload).hexdigest()[:16]
    stem = f"id_{iteration:06d}_{digest}"
    (out_dir / f"{stem}.http").write_bytes(payload)
    if response:
        (out_dir / f"{stem}.response").write_bytes(response[:64 * 1024])


def parse_http_status(response: bytes) -> str | None:
    first = response.split(b"\r\n", 1)[0].decode("latin1", errors="ignore")
    parts = first.split()
    if len(parts) >= 2 and parts[0].startswith("HTTP/"):
        return parts[1]
    return None
