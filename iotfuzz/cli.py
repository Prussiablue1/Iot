from __future__ import annotations

import argparse
from pathlib import Path

from .analyzer import analyze_rootfs, format_report
from .extractor import extract_firmware, extract_with_sasquatch, find_rootfs_candidates, find_squashfs_images
from .fuzzer import write_afl_socket_harness, write_boofuzz_script
from .http_fuzzer import filter_live_http_seeds, replay_http_case, run_http_fuzz
from .orchestrator import auto_rehost, batch_rehost, fuzz_with_restarts
from .rehoster import build_rehost_plan, generate_rehost_script
from .seedgen import generate_http_seeds
from .triage import summarize_crashes, summarize_http_cases
from .util import ToolError, write_json


def main() -> int:
    parser = argparse.ArgumentParser(prog="iotfuzz", description="IoT firmware fuzzing MVP")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_extract = sub.add_parser("extract", help="Extract firmware with binwalk")
    p_extract.add_argument("firmware", type=Path)
    p_extract.add_argument("-o", "--out", type=Path)
    p_extract.add_argument("--force", action="store_true")

    p_analyze = sub.add_parser("analyze", help="Analyze an extracted rootfs")
    p_analyze.add_argument("rootfs", type=Path)
    p_analyze.add_argument("-o", "--out", type=Path)

    p_pipeline = sub.add_parser("pipeline", help="Extract firmware, analyze first rootfs, generate seeds/scripts")
    p_pipeline.add_argument("firmware", type=Path)
    p_pipeline.add_argument("-o", "--out", type=Path)
    p_pipeline.add_argument("--force", action="store_true")

    p_seed = sub.add_parser("seedgen", help="Generate HTTP seed corpus from a rootfs")
    p_seed.add_argument("rootfs", type=Path)
    p_seed.add_argument("-o", "--out", type=Path, required=True)

    p_rehost = sub.add_parser("make-rehost", help="Generate a QEMU/chroot service runner")
    p_rehost.add_argument("rootfs", type=Path)
    p_rehost.add_argument("-o", "--out", type=Path, required=True)

    p_plan_rehost = sub.add_parser("plan-rehost", help="Show the rehosting profile and interventions for a rootfs")
    p_plan_rehost.add_argument("rootfs", type=Path)
    p_plan_rehost.add_argument("-o", "--out", type=Path)

    p_auto_rehost = sub.add_parser("auto-rehost", help="Generate, run, and health-check a rehosted service")
    p_auto_rehost.add_argument("rootfs", type=Path)
    p_auto_rehost.add_argument("-o", "--out", type=Path, required=True)
    p_auto_rehost.add_argument("--host", default="127.0.0.1")
    p_auto_rehost.add_argument("--port", type=int, default=8080)
    p_auto_rehost.add_argument("--startup-timeout", type=float, default=6.0)
    p_auto_rehost.add_argument("--health-path", action="append", default=[], help="Health path to try; repeatable")
    p_auto_rehost.add_argument("--health-timeout", type=float, default=2.0)
    p_auto_rehost.add_argument("--kill-existing", action="store_true", help="Kill existing qemu httpd/xmldb processes first")

    p_batch_rehost = sub.add_parser("batch-rehost", help="Run auto-rehost over multiple rootfs directories")
    p_batch_rehost.add_argument("rootfs", nargs="+", type=Path)
    p_batch_rehost.add_argument("-o", "--out", type=Path, required=True)
    p_batch_rehost.add_argument("--host", default="127.0.0.1")
    p_batch_rehost.add_argument("--port", type=int, default=8080)
    p_batch_rehost.add_argument("--startup-timeout", type=float, default=6.0)
    p_batch_rehost.add_argument("--health-timeout", type=float, default=2.0)

    p_boofuzz = sub.add_parser("make-boofuzz", help="Generate a boofuzz HTTP fuzzer script")
    p_boofuzz.add_argument("host")
    p_boofuzz.add_argument("port", type=int)
    p_boofuzz.add_argument("-o", "--out", type=Path, required=True)

    p_afl = sub.add_parser("make-afl-harness", help="Generate a simple TCP sender for AFL inputs")
    p_afl.add_argument("-o", "--out", type=Path, required=True)

    p_triage = sub.add_parser("triage", help="Summarize crash corpus by hash")
    p_triage.add_argument("crash_dir", type=Path)
    p_triage.add_argument("-o", "--out", type=Path)

    p_triage_http = sub.add_parser("triage-http", help="Summarize saved HTTP interesting cases")
    p_triage_http.add_argument("case_dir", type=Path)
    p_triage_http.add_argument("-o", "--out", type=Path)

    p_http_fuzz = sub.add_parser("fuzz-http", help="Run a lightweight HTTP corpus/mutation fuzzer")
    p_http_fuzz.add_argument("seed_dir", type=Path)
    p_http_fuzz.add_argument("-o", "--out", type=Path, required=True)
    p_http_fuzz.add_argument("--host", default="127.0.0.1")
    p_http_fuzz.add_argument("--port", type=int, default=8080)
    p_http_fuzz.add_argument("-n", "--iterations", type=int, default=1000)
    p_http_fuzz.add_argument("--timeout", type=float, default=1.0)
    p_http_fuzz.add_argument("--mode", choices=["static", "dynamic", "hnap", "danger", "all"], default="static")
    p_http_fuzz.add_argument("--no-mutate", action="store_true")
    p_http_fuzz.add_argument("--sequential", action="store_true")
    p_http_fuzz.add_argument("--basic-auth", help="Add HTTP Basic auth as user:password")
    p_http_fuzz.add_argument("--header", action="append", default=[], help="Add/replace a request header, e.g. 'Cookie: uid=...'")
    p_http_fuzz.add_argument("--health-path", help="Path used to confirm the service is still alive after timeout/connection errors")
    p_http_fuzz.add_argument("--health-timeout", type=float, help="Timeout for health checks; defaults to --timeout")
    p_http_fuzz.add_argument("--stop-on-crash", action="store_true", help="Stop fuzzing after the first health-check-confirmed crash")

    p_replay_http = sub.add_parser("replay-http", help="Replay one saved HTTP request")
    p_replay_http.add_argument("request", type=Path)
    p_replay_http.add_argument("-o", "--out", type=Path)
    p_replay_http.add_argument("--host", default="127.0.0.1")
    p_replay_http.add_argument("--port", type=int, default=8080)
    p_replay_http.add_argument("--timeout", type=float, default=2.0)
    p_replay_http.add_argument("--basic-auth", help="Add HTTP Basic auth as user:password")
    p_replay_http.add_argument("--header", action="append", default=[], help="Add/replace a request header, e.g. 'Cookie: uid=...'")
    p_replay_http.add_argument("--health-path", help="Path used to confirm the service is still alive after replay")
    p_replay_http.add_argument("--health-timeout", type=float, help="Timeout for health checks; defaults to --timeout")

    p_filter_http = sub.add_parser("filter-http-seeds", help="Probe HTTP seeds and copy live ones to a new corpus")
    p_filter_http.add_argument("seed_dir", type=Path)
    p_filter_http.add_argument("-o", "--out", type=Path, required=True)
    p_filter_http.add_argument("--host", default="127.0.0.1")
    p_filter_http.add_argument("--port", type=int, default=8080)
    p_filter_http.add_argument("--timeout", type=float, default=1.0)
    p_filter_http.add_argument("--mode", choices=["static", "dynamic", "hnap", "danger", "all"], default="dynamic")
    p_filter_http.add_argument("--include-status", action="append", default=[], help="Only keep this HTTP status; repeatable")
    p_filter_http.add_argument("--exclude-status", action="append", default=["404"], help="Drop this HTTP status; repeatable")
    p_filter_http.add_argument("--basic-auth", help="Add HTTP Basic auth as user:password")
    p_filter_http.add_argument("--header", action="append", default=[], help="Add/replace a request header, e.g. 'Cookie: uid=...'")
    p_filter_http.add_argument("--health-path", help="Path used to confirm the service is still alive after transport errors")
    p_filter_http.add_argument("--health-timeout", type=float, help="Timeout for health checks; defaults to --timeout")
    p_filter_http.add_argument("--stop-on-crash", action="store_true", help="Stop probing after the first health-check-confirmed crash")

    p_restart_fuzz = sub.add_parser("fuzz-http-restart", help="Fuzz HTTP seeds, restart the rehosted service after crash candidates, and continue")
    p_restart_fuzz.add_argument("rootfs", type=Path)
    p_restart_fuzz.add_argument("seed_dir", type=Path)
    p_restart_fuzz.add_argument("-o", "--out", type=Path, required=True)
    p_restart_fuzz.add_argument("--host", default="127.0.0.1")
    p_restart_fuzz.add_argument("--port", type=int, default=8080)
    p_restart_fuzz.add_argument("-n", "--iterations", type=int, default=1000)
    p_restart_fuzz.add_argument("--timeout", type=float, default=1.0)
    p_restart_fuzz.add_argument("--mode", choices=["static", "dynamic", "hnap", "danger", "all"], default="danger")
    p_restart_fuzz.add_argument("--health-path")
    p_restart_fuzz.add_argument("--health-timeout", type=float)
    p_restart_fuzz.add_argument("--startup-timeout", type=float, default=8.0)
    p_restart_fuzz.add_argument("--max-restarts", type=int, default=10)

    args = parser.parse_args()

    try:
        if args.cmd == "extract":
            out = extract_firmware(args.firmware, args.out, args.force)
            print(f"Extracted to: {out}")
            for root in find_rootfs_candidates(out):
                print(f"Rootfs candidate: {root}")
            return 0

        if args.cmd == "analyze":
            report_path = args.out or Path("results") / "analysis.json"
            report = analyze_rootfs(args.rootfs, report_path)
            print(format_report(report))
            print(f"\nJSON report: {report_path}")
            return 0

        if args.cmd == "pipeline":
            extract_dir = extract_firmware(args.firmware, args.out, args.force)
            roots = find_rootfs_candidates(extract_dir)
            if not roots:
                squashfs_images = find_squashfs_images(extract_dir)
                if not squashfs_images:
                    raise RuntimeError(f"No rootfs candidate found under {extract_dir}")
                rootfs = extract_with_sasquatch(squashfs_images[0], extract_dir / "sasquatch-rootfs")
                roots = [rootfs]
            rootfs = roots[0]
            result_dir = Path("results") / args.firmware.stem
            report = analyze_rootfs(rootfs, result_dir / "analysis.json")
            seeds = generate_http_seeds(rootfs, result_dir / "seeds")
            write_boofuzz_script("127.0.0.1", 8080, result_dir / "boofuzz_http.py")
            write_afl_socket_harness(result_dir / "afl_tcp_sender.py")
            if report.web_services:
                generate_rehost_script(rootfs, report.web_services[0], result_dir / "run_service.sh")
            print(format_report(report))
            print(f"\nSeeds: {len(seeds)} in {result_dir / 'seeds'}")
            print(f"Results: {result_dir}")
            return 0

        if args.cmd == "seedgen":
            seeds = generate_http_seeds(args.rootfs, args.out)
            print(f"Wrote {len(seeds)} seeds to {args.out}")
            return 0

        if args.cmd == "make-rehost":
            path = generate_rehost_script(args.rootfs, None, args.out)
            print(f"Wrote rehost script: {path}")
            return 0

        if args.cmd == "plan-rehost":
            plan = build_rehost_plan(args.rootfs)
            if args.out:
                write_json(args.out, plan)
                print(f"Wrote rehost plan: {args.out}")
            print(f"Rootfs: {plan['rootfs']}")
            print(f"QEMU: {plan['qemu']}")
            print(f"Service: {plan['service']}")
            print(f"Profile: {plan['profile'] or 'generic'}")
            if plan["interventions"]:
                print("Interventions: " + ", ".join(plan["interventions"]))
            if plan["health_paths"]:
                print("Suggested health paths: " + ", ".join(plan["health_paths"]))
            return 0

        if args.cmd == "auto-rehost":
            result = auto_rehost(
                rootfs=args.rootfs,
                out_dir=args.out,
                host=args.host,
                port=args.port,
                startup_timeout=args.startup_timeout,
                health_paths=args.health_path or None,
                health_timeout=args.health_timeout,
                kill_existing=args.kill_existing,
            )
            print(f"Success: {result['success']}")
            print(f"Profile: {result['plan'].get('profile') or 'generic'}")
            if result["selected_health_path"]:
                print(f"Health path: {result['selected_health_path']}")
            print(f"PID: {result['pid']}")
            print(f"Result: {args.out / 'auto_rehost.json'}")
            print(f"Log: {args.out / 'auto_rehost.log'}")
            return 0

        if args.cmd == "batch-rehost":
            summary = batch_rehost(
                rootfs_list=args.rootfs,
                out_dir=args.out,
                host=args.host,
                port=args.port,
                startup_timeout=args.startup_timeout,
                health_timeout=args.health_timeout,
            )
            print(f"Rehosted {summary['successes']}/{summary['total']} rootfs directories")
            for row in summary["results"]:
                status = "OK" if row["success"] else "FAIL"
                detail = row["profile"] or row["error"] or "generic"
                print(f"{status} {row['name']} {detail}")
            print(f"Summary: {args.out / 'batch_rehost.json'}")
            return 0

        if args.cmd == "make-boofuzz":
            path = write_boofuzz_script(args.host, args.port, args.out)
            print(f"Wrote boofuzz script: {path}")
            return 0

        if args.cmd == "make-afl-harness":
            path = write_afl_socket_harness(args.out)
            print(f"Wrote AFL TCP sender: {path}")
            return 0

        if args.cmd == "triage":
            rows = summarize_crashes(args.crash_dir)
            if args.out:
                write_json(args.out, rows)
                print(f"Wrote crash summary: {args.out}")
            else:
                for row in rows:
                    print(f"{row['sha256']} {row['size']:>8} {row['path']}")
            return 0

        if args.cmd == "triage-http":
            summary = summarize_http_cases(args.case_dir)
            if args.out:
                write_json(args.out, summary)
                print(f"Wrote HTTP case summary: {args.out}")
            print(f"Cases: {summary['total']}")
            if summary["status_counts"]:
                codes = ", ".join(f"{k}={v}" for k, v in summary["status_counts"].items())
                print(f"HTTP status: {codes}")
            if summary["top_actions"]:
                actions = ", ".join(f"{k}={v}" for k, v in summary["top_actions"][:8])
                print(f"Top actions: {actions}")
            return 0

        if args.cmd == "fuzz-http":
            summary = run_http_fuzz(
                seed_dir=args.seed_dir,
                out_dir=args.out,
                host=args.host,
                port=args.port,
                iterations=args.iterations,
                timeout=args.timeout,
                mode=args.mode,
                mutate=not args.no_mutate,
                sequential=args.sequential,
                basic_auth=args.basic_auth,
                headers=args.header,
                health_path=args.health_path,
                health_timeout=args.health_timeout,
                stop_on_crash=args.stop_on_crash,
            )
            stats = summary["stats"]
            print(
                f"Sent {stats['sent']} cases: ok={stats['ok']} "
                f"timeouts={stats['timeouts']} conn_errors={stats['connection_errors']} "
                f"crashes={stats['crashes']}"
            )
            if summary["status_codes"]:
                codes = ", ".join(f"{k}={v}" for k, v in sorted(summary["status_codes"].items()))
                print(f"HTTP status: {codes}")
            print(f"Unique response prefixes: {summary['unique_response_prefixes']}")
            print(f"Summary: {args.out / 'summary.json'}")
            return 0

        if args.cmd == "replay-http":
            result = replay_http_case(
                request_path=args.request,
                out_path=args.out,
                host=args.host,
                port=args.port,
                timeout=args.timeout,
                basic_auth=args.basic_auth,
                headers=args.header,
                health_path=args.health_path,
                health_timeout=args.health_timeout,
            )
            print(f"Transport status: {result['status']}")
            if result["http_status"]:
                print(f"HTTP status: {result['http_status']}")
            print(f"Response bytes: {result['response_len']}")
            if args.health_path:
                print(f"Healthy after replay: {result['healthy']}")
                print(f"Crash suspected: {result['crash_suspected']}")
            if args.out:
                print(f"Response: {args.out}")
            return 0

        if args.cmd == "filter-http-seeds":
            summary = filter_live_http_seeds(
                seed_dir=args.seed_dir,
                out_dir=args.out,
                host=args.host,
                port=args.port,
                timeout=args.timeout,
                mode=args.mode,
                include_statuses=set(args.include_status),
                exclude_statuses=set(args.exclude_status),
                basic_auth=args.basic_auth,
                headers=args.header,
                health_path=args.health_path,
                health_timeout=args.health_timeout,
                stop_on_crash=args.stop_on_crash,
            )
            print(
                f"Probed {summary['probed']}/{summary['total']} seeds; "
                f"copied {summary['copied']} to {args.out}; crashes={summary['crashes']}"
            )
            if summary["status_counts"]:
                codes = ", ".join(f"{k}={v}" for k, v in summary["status_counts"].items())
                print(f"HTTP status: {codes}")
            print(f"Summary: {args.out / 'filter_summary.json'}")
            return 0

        if args.cmd == "fuzz-http-restart":
            summary = fuzz_with_restarts(
                rootfs=args.rootfs,
                seed_dir=args.seed_dir,
                out_dir=args.out,
                mode=args.mode,
                iterations=args.iterations,
                host=args.host,
                port=args.port,
                timeout=args.timeout,
                health_path=args.health_path,
                health_timeout=args.health_timeout,
                startup_timeout=args.startup_timeout,
                max_restarts=args.max_restarts,
            )
            stats = summary["stats"]
            print(
                f"Sent {stats['sent']} cases: ok={stats['ok']} "
                f"timeouts={stats['timeouts']} conn_errors={stats['connection_errors']} "
                f"crashes={stats['crashes']} restarts={summary['restarts']}"
            )
            if summary["status_codes"]:
                codes = ", ".join(f"{k}={v}" for k, v in sorted(summary["status_codes"].items()))
                print(f"HTTP status: {codes}")
            print(f"Summary: {args.out / 'restart_fuzz_summary.json'}")
            return 0

    except (ToolError, FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}")
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
