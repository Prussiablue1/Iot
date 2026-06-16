from __future__ import annotations

import subprocess
import time
import hashlib
from pathlib import Path

from .http_fuzzer import filter_seed_files, parse_http_status, service_is_healthy, send_payload, split_http_message
from .rehoster import build_rehost_plan, generate_rehost_script
from .util import write_json


def auto_rehost(
    rootfs: Path,
    out_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8080,
    startup_timeout: float = 6.0,
    health_paths: list[str] | None = None,
    health_timeout: float = 2.0,
    kill_existing: bool = False,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    plan = build_rehost_plan(rootfs)
    script_path = generate_rehost_script(rootfs, None, out_dir / "run_service_auto.sh")
    write_json(out_dir / "rehost_plan.json", plan)

    if kill_existing:
        kill_existing_services()

    log_path = out_dir / "auto_rehost.log"
    log_file = log_path.open("wb")
    process = subprocess.Popen(
        ["bash", str(script_path)],
        stdout=log_file,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )

    candidates = health_paths or plan.get("health_paths") or ["/"]
    attempts = []
    deadline = time.time() + startup_timeout
    success = False
    selected_health_path = None
    while time.time() < deadline and not success:
        for path in candidates:
            healthy = service_is_healthy(host, port, path, health_timeout)
            attempts.append({"path": path, "healthy": healthy, "time": round(time.time(), 3)})
            if healthy:
                success = True
                selected_health_path = path
                break
        if not success:
            time.sleep(0.5)

    result = {
        "rootfs": str(rootfs.resolve()),
        "out_dir": str(out_dir.resolve()),
        "script": str(script_path.resolve()),
        "log": str(log_path.resolve()),
        "pid": process.pid,
        "host": host,
        "port": port,
        "startup_timeout": startup_timeout,
        "health_timeout": health_timeout,
        "success": success,
        "selected_health_path": selected_health_path,
        "attempts": attempts,
        "plan": plan,
    }
    write_json(out_dir / "auto_rehost.json", result)
    log_file.close()
    return result


def batch_rehost(
    rootfs_list: list[Path],
    out_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8080,
    startup_timeout: float = 6.0,
    health_timeout: float = 2.0,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for rootfs in rootfs_list:
        name = safe_batch_name(rootfs)
        target_out = out_dir / name
        try:
            result = auto_rehost(
                rootfs=rootfs,
                out_dir=target_out,
                host=host,
                port=port,
                startup_timeout=startup_timeout,
                health_timeout=health_timeout,
                kill_existing=True,
            )
            rows.append(
                {
                    "name": name,
                    "rootfs": str(rootfs),
                    "success": result["success"],
                    "profile": result["plan"].get("profile"),
                    "health_path": result["selected_health_path"],
                    "result": str(target_out / "auto_rehost.json"),
                    "log": str(target_out / "auto_rehost.log"),
                    "error": None,
                }
            )
        except Exception as exc:
            rows.append(
                {
                    "name": name,
                    "rootfs": str(rootfs),
                    "success": False,
                    "profile": None,
                    "health_path": None,
                    "result": None,
                    "log": None,
                    "error": str(exc),
                }
            )
    kill_existing_services()
    summary = {
        "out_dir": str(out_dir.resolve()),
        "total": len(rows),
        "successes": sum(1 for row in rows if row["success"]),
        "failures": sum(1 for row in rows if not row["success"]),
        "results": rows,
    }
    write_json(out_dir / "batch_rehost.json", summary)
    return summary


def fuzz_with_restarts(
    rootfs: Path,
    seed_dir: Path,
    out_dir: Path,
    mode: str = "danger",
    iterations: int = 1000,
    host: str = "127.0.0.1",
    port: int = 8080,
    timeout: float = 1.0,
    health_path: str | None = None,
    health_timeout: float | None = None,
    startup_timeout: float = 8.0,
    max_restarts: int = 10,
) -> dict:
    from .http_fuzzer import mutate_hnap_payload, mutate_http_payload, save_case
    import random

    out_dir.mkdir(parents=True, exist_ok=True)
    crashes_dir = out_dir / "crashes"
    interesting_dir = out_dir / "interesting"
    crashes_dir.mkdir(exist_ok=True)
    interesting_dir.mkdir(exist_ok=True)

    rng = random.Random(1337)
    seed_files = filter_seed_files(seed_dir, mode)
    rehost = auto_rehost(
        rootfs=rootfs,
        out_dir=out_dir / "rehost_0000",
        host=host,
        port=port,
        startup_timeout=startup_timeout,
        health_paths=[health_path] if health_path else None,
        health_timeout=health_timeout or timeout,
        kill_existing=True,
    )
    active_health_path = health_path or rehost.get("selected_health_path") or "/"
    restarts = 0
    events = []
    status_counts: dict[str, int] = {}
    sent = ok = timeouts = connection_errors = crashes = 0
    crash_groups: dict[str, dict] = {}

    for i in range(iterations):
        if not seed_files:
            break
        seed_path = rng.choice(seed_files)
        payload = seed_path.read_bytes()
        payload = mutate_hnap_payload(payload, rng) if mode == "hnap" else mutate_http_payload(payload, rng)
        status, response = send_payload(host, port, payload, timeout)
        sent += 1
        event = {
            "iteration": i,
            "seed": str(seed_path),
            "status": status,
            "response_len": len(response),
        }
        if status == "ok":
            ok += 1
            code = parse_http_status(response)
            if code:
                status_counts[code] = status_counts.get(code, 0) + 1
            if b"500 " in response[:128]:
                save_case(interesting_dir, i, payload, response)
                events.append(event)
            continue
        if status == "timeout":
            timeouts += 1
        else:
            connection_errors += 1
        healthy = service_is_healthy(host, port, active_health_path, health_timeout or timeout)
        event["healthy_after"] = healthy
        events.append(event)
        save_case(interesting_dir, i, payload, response)
        if not healthy:
            crashes += 1
            save_case(crashes_dir, i, payload, response)
            key = crash_group_key(payload, response)
            if key not in crash_groups:
                crash_groups[key] = {
                    "target": parse_request_target(payload),
                    "response_hash": hashlib.sha256(response[:4096]).hexdigest()[:16] if response else "empty",
                    "count": 0,
                    "first_iteration": i,
                    "first_seed": str(seed_path),
                }
            crash_groups[key]["count"] += 1
            if restarts >= max_restarts:
                event["restart_skipped"] = "max_restarts_reached"
                break
            restarts += 1
            rehost = auto_rehost(
                rootfs=rootfs,
                out_dir=out_dir / f"rehost_{restarts:04d}",
                host=host,
                port=port,
                startup_timeout=startup_timeout,
                health_paths=[active_health_path],
                health_timeout=health_timeout or timeout,
                kill_existing=True,
            )
            event["restarted"] = rehost["success"]
            if not rehost["success"]:
                break

    kill_existing_services()
    summary = {
        "rootfs": str(rootfs),
        "seed_dir": str(seed_dir),
        "out_dir": str(out_dir),
        "mode": mode,
        "iterations": iterations,
        "seed_files": len(seed_files),
        "health_path": active_health_path,
        "max_restarts": max_restarts,
        "restarts": restarts,
        "stats": {
            "sent": sent,
            "ok": ok,
            "timeouts": timeouts,
            "connection_errors": connection_errors,
            "crashes": crashes,
        },
        "status_codes": status_counts,
        "crash_groups": sorted(crash_groups.values(), key=lambda row: row["count"], reverse=True),
        "events": events[:500],
    }
    write_json(out_dir / "restart_fuzz_summary.json", summary)
    return summary


def kill_existing_services() -> None:
    patterns = [
        "[q]emu-.* /sbin/httpd",
        "[q]emu-.* /usr/sbin/xmldb",
        "[q]emu-.* /usr/sbin/hnap",
    ]
    for pattern in patterns:
        subprocess.run(["pkill", "-f", pattern], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def safe_batch_name(rootfs: Path) -> str:
    parts = list(rootfs.resolve().parts)
    if len(parts) >= 2:
        return parts[-2] if parts[-1] in {"squashfs-root", "sasquatch-rootfs"} else parts[-1]
    return rootfs.name or "rootfs"


def parse_request_target(payload: bytes) -> str:
    first = payload.splitlines()[0].decode("latin1", errors="ignore") if payload else ""
    parts = first.split()
    return parts[1] if len(parts) >= 2 else "unknown"


def crash_group_key(payload: bytes, response: bytes) -> str:
    target = parse_request_target(payload)
    split = split_http_message(payload)
    body = split[2] if split else payload
    body_prefix = hashlib.sha256(body[:128]).hexdigest()[:12] if body else "empty"
    response_hash = hashlib.sha256(response[:4096]).hexdigest()[:12] if response else "empty"
    return f"{target}:{body_prefix}:{response_hash}"
