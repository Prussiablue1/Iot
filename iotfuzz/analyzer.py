from __future__ import annotations

import re
from pathlib import Path

from .models import AnalysisReport, Architecture, WebService
from .util import read_text_lossy, require_tool, run, write_json

WEB_SERVICE_NAMES = {
    "httpd",
    "boa",
    "lighttpd",
    "mini_httpd",
    "uhttpd",
    "goahead",
    "webs",
    "thttpd",
}

WEB_ROOT_NAMES = ("www", "web", "htdocs", "html", "wwwroot", "webroot")
STARTUP_PATTERNS = re.compile(r"(httpd|boa|lighttpd|mini_httpd|uhttpd|goahead|webs|thttpd)", re.I)


def analyze_rootfs(rootfs: Path, report_path: Path | None = None) -> AnalysisReport:
    require_tool("file")
    rootfs = rootfs.resolve()
    if not rootfs.exists():
        raise FileNotFoundError(rootfs)

    arch = detect_architecture(rootfs)
    services = find_web_services(rootfs)
    web_roots = find_web_roots(rootfs)
    startup_hits = find_startup_hits(rootfs)
    report = AnalysisReport(rootfs, arch, services, web_roots, startup_hits)

    if report_path:
        write_json(report_path, report_to_json(report))
    return report


def detect_architecture(rootfs: Path) -> Architecture | None:
    candidates = [
        rootfs / "bin" / "busybox",
        rootfs / "bin" / "sh",
        rootfs / "sbin" / "init",
    ]
    candidates.extend(p for p in rootfs.rglob("*") if p.is_file() and p.name in WEB_SERVICE_NAMES)

    for candidate in candidates:
        if not candidate.exists() or not candidate.is_file():
            continue
        output = run(["file", str(candidate)], check=False).stdout.strip()
        qemu = qemu_for_file_output(output)
        if qemu:
            return Architecture(
                name=arch_name_from_file_output(output),
                endian=endian_from_file_output(output),
                qemu=qemu,
                sample_binary=candidate,
                file_output=output,
            )
    return None


def qemu_for_file_output(output: str) -> str | None:
    lower = output.lower()
    if "mips" in lower:
        if "lsb" in lower or "little-endian" in lower:
            return "qemu-mipsel-static"
        return "qemu-mips-static"
    if "aarch64" in lower or "arm aarch64" in lower:
        return "qemu-aarch64-static"
    if "arm" in lower:
        return "qemu-arm-static"
    if "intel 80386" in lower or "x86-64" in lower:
        return ""
    return None


def arch_name_from_file_output(output: str) -> str:
    lower = output.lower()
    if "mips" in lower:
        return "mips"
    if "aarch64" in lower:
        return "aarch64"
    if "arm" in lower:
        return "arm"
    if "x86-64" in lower:
        return "x86_64"
    return "unknown"


def endian_from_file_output(output: str) -> str | None:
    lower = output.lower()
    if "lsb" in lower or "little-endian" in lower:
        return "little"
    if "msb" in lower or "big-endian" in lower:
        return "big"
    return None


def find_web_services(rootfs: Path) -> list[WebService]:
    services: list[WebService] = []
    for path in rootfs.rglob("*"):
        if not path.is_file() or path.name not in WEB_SERVICE_NAMES:
            continue
        output = run(["file", str(path)], check=False).stdout.strip()
        services.append(
            WebService(
                path=path,
                name=path.name,
                file_output=output,
                guessed_args=guess_service_args(path.name, rootfs),
            )
        )
    return sorted(services, key=lambda s: str(s.path))


def guess_service_args(service_name: str, rootfs: Path) -> list[str]:
    web_roots = find_web_roots(rootfs)
    if service_name == "httpd" and (
        (rootfs / "etc" / "services" / "HTTP" / "httpcfg.php").exists()
        or (rootfs / "etc" / "templates" / "httpd" / "httpd.php").exists()
    ):
        return ["-f", "/var/run/iotfuzz_httpd.conf"]
    if service_name in {"boa"}:
        return ["-c", "/etc"]
    if service_name in {"lighttpd"}:
        return ["-f", "/etc/lighttpd.conf"]
    if service_name in {"httpd", "mini_httpd", "uhttpd"} and web_roots:
        rel = "/" + str(web_roots[0].relative_to(rootfs)).replace("\\", "/")
        return ["-p", "8080", "-h", rel]
    return []


def find_web_roots(rootfs: Path) -> list[Path]:
    roots = []
    for name in WEB_ROOT_NAMES:
        for path in rootfs.rglob(name):
            if path.is_dir() and has_web_files(path):
                roots.append(path.resolve())
    return sorted(set(roots), key=lambda p: str(p))


def has_web_files(path: Path) -> bool:
    web_exts = {".html", ".htm", ".asp", ".cgi", ".js", ".php", ".shtml"}
    for child in path.rglob("*"):
        if child.is_file() and child.suffix.lower() in web_exts:
            return True
    return False


def find_startup_hits(rootfs: Path) -> list[tuple[Path, str]]:
    hits: list[tuple[Path, str]] = []
    for base in (rootfs / "etc", rootfs / "etc_ro", rootfs / "usr" / "etc"):
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.stat().st_size > 512_000:
                continue
            text = read_text_lossy(path)
            for line in text.splitlines():
                if STARTUP_PATTERNS.search(line):
                    hits.append((path, line.strip()))
    return hits[:200]


def report_to_json(report: AnalysisReport) -> dict:
    return {
        "rootfs": str(report.rootfs),
        "architecture": architecture_to_json(report.architecture) if report.architecture else None,
        "web_services": [service_to_json(s) for s in report.web_services],
        "web_roots": [str(p) for p in report.web_roots],
        "startup_hits": [{"file": str(p), "line": line} for p, line in report.startup_hits],
    }


def architecture_to_json(arch: Architecture) -> dict:
    return {
        "name": arch.name,
        "endian": arch.endian,
        "qemu": arch.qemu,
        "sample_binary": str(arch.sample_binary),
        "file_output": arch.file_output,
    }


def service_to_json(service: WebService) -> dict:
    return {
        "path": str(service.path),
        "name": service.name,
        "file_output": service.file_output,
        "guessed_args": service.guessed_args,
    }


def format_report(report: AnalysisReport) -> str:
    lines = [f"Rootfs: {report.rootfs}"]
    if report.architecture:
        lines.extend(
            [
                f"Architecture: {report.architecture.name} ({report.architecture.endian or 'unknown endian'})",
                f"QEMU: {report.architecture.qemu or 'native/no qemu needed'}",
                f"Sample binary: {report.architecture.sample_binary}",
            ]
        )
    else:
        lines.append("Architecture: not detected")

    lines.append("")
    lines.append(f"Web services: {len(report.web_services)}")
    for svc in report.web_services:
        args = " ".join(svc.guessed_args)
        lines.append(f"  - {svc.path} {args}".rstrip())

    lines.append("")
    lines.append(f"Web roots: {len(report.web_roots)}")
    for root in report.web_roots:
        lines.append(f"  - {root}")

    lines.append("")
    lines.append(f"Startup hits: {len(report.startup_hits)}")
    for path, line in report.startup_hits[:20]:
        lines.append(f"  - {path}: {line}")
    if len(report.startup_hits) > 20:
        lines.append(f"  ... {len(report.startup_hits) - 20} more")
    return "\n".join(lines)
