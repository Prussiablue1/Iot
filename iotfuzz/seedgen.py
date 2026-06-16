from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import quote

from .analyzer import find_web_roots
from .util import read_text_lossy

HREF_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"']+)["']""", re.I)
AJAX_RE = re.compile(r"""["'](/[^"']+\.(?:cgi|asp|php|json|txt|xml)(?:\?[^"']*)?)["']""", re.I)
INPUT_RE = re.compile(r"""<input\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.I)
METHOD_RE = re.compile(r"""<form\b[^>]*\bmethod\s*=\s*["']?([a-z]+)["']?""", re.I)
ACTION_RE = re.compile(r"""<form\b[^>]*\baction\s*=\s*["']([^"']+)["']""", re.I)
FORM_RE = re.compile(r"""<form\b.*?</form>""", re.I | re.S)


def generate_http_seeds(rootfs: Path, out_dir: Path) -> list[Path]:
    rootfs = rootfs.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    urls = collect_urls(rootfs)
    forms = collect_forms(rootfs)
    hnap_actions = collect_hnap_actions(rootfs)
    dangerous = collect_dangerous_endpoints(rootfs)

    seeds: list[tuple[str, bytes]] = []
    seeds.append(("get_root.http", http_get("/")))

    for idx, url in enumerate(sorted(url for url in urls if url != "/")):
        safe = safe_name(url)
        seeds.append((f"get_{idx:04d}_{safe}.http", http_get(url)))

    for idx, form in enumerate(forms):
        method, action, fields = form
        name = f"form_{idx:04d}_{safe_name(action)}.http"
        if method == "post":
            seeds.append((name, http_post(action, fields)))
        else:
            query = "&".join(f"{quote(k)}=FUZZ" for k in fields) or "q=FUZZ"
            sep = "&" if "?" in action else "?"
            seeds.append((name, http_get(f"{action}{sep}{query}")))

    for idx, action in enumerate(hnap_actions):
        seeds.append((f"hnap_{idx:04d}_{safe_name(action)}.http", hnap_post(action)))

    for idx, seed in enumerate(dangerous):
        name, payload = seed
        seeds.append((f"danger_{idx:04d}_{safe_name(name)}.http", payload))

    written: list[Path] = []
    seen_names: set[str] = set()
    for name, payload in seeds:
        if name in seen_names:
            continue
        seen_names.add(name)
        path = out_dir / name[:160]
        path.write_bytes(payload)
        written.append(path)
    return written


def collect_urls(rootfs: Path) -> set[str]:
    urls = {"/"}
    for web_root in find_web_roots(rootfs):
        for path in web_root.rglob("*"):
            if not path.is_file() or path.stat().st_size > 512_000:
                continue
            rel = "/" + str(path.relative_to(web_root)).replace("\\", "/")
            if path.suffix.lower() in {".html", ".htm", ".asp", ".cgi", ".php", ".shtml"}:
                urls.add(rel)
            if path.suffix.lower() not in {".html", ".htm", ".asp", ".js", ".php", ".shtml", ".cgi"}:
                continue
            text = read_text_lossy(path)
            for match in HREF_RE.findall(text):
                normalized = normalize_url(match)
                if normalized:
                    urls.add(normalized)
            for match in AJAX_RE.findall(text):
                normalized = normalize_url(match)
                if normalized:
                    urls.add(normalized)
    return urls


def collect_forms(rootfs: Path) -> list[tuple[str, str, list[str]]]:
    forms: list[tuple[str, str, list[str]]] = []
    for web_root in find_web_roots(rootfs):
        for path in web_root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in {".html", ".htm", ".asp", ".php", ".shtml"}:
                continue
            text = read_text_lossy(path)
            for form_html in FORM_RE.findall(text):
                method_match = METHOD_RE.search(form_html)
                action_match = ACTION_RE.search(form_html)
                method = method_match.group(1).lower() if method_match else "get"
                action = normalize_url(action_match.group(1)) if action_match else "/"
                fields = sorted(set(INPUT_RE.findall(form_html))) or ["q"]
                forms.append((method, action or "/", fields))
    return forms


def collect_hnap_actions(rootfs: Path) -> list[str]:
    hnap_dir = rootfs / "etc" / "templates" / "hnap"
    if not hnap_dir.exists():
        return []
    actions = []
    for path in sorted(hnap_dir.glob("*.php")):
        actions.append(path.stem)
    return actions


def collect_dangerous_endpoints(rootfs: Path) -> list[tuple[str, bytes]]:
    web_roots = find_web_roots(rootfs)
    files = [p for root in web_roots for p in root.rglob("*") if p.is_file()]
    names = {p.name for p in files}
    endpoints: list[tuple[str, bytes]] = []
    templates = [
        ("/upload_config._int", {"configuration": "FUZZ"}),
        ("/upload_firmware._int", {"firmware": "FUZZ"}),
        ("/fwupload.cgi", {"file": "FUZZ"}),
        ("/cgi-bin/upload.cgi", {"file": "FUZZ"}),
        ("/apply.cgi", {"submit-url": "/index.asp", "action": "Apply", "data": "FUZZ"}),
        ("/goform/formSysCmd", {"sysCmd": "FUZZ", "apply": "Apply"}),
        ("/goform/execCommand", {"cmd": "FUZZ"}),
        ("/diagnostic.php", {"ping_ipaddr": "FUZZ", "ping": "Ping"}),
        ("/tools_vct_testing.php", {"dst": "FUZZ"}),
        ("/ping.cgi", {"ping_ipaddr": "FUZZ", "submit": "Ping"}),
        ("/traceroute.cgi", {"target": "FUZZ", "submit": "Traceroute"}),
    ]
    for path, fields in templates:
        basename = path.rsplit("/", 1)[-1]
        if basename in names or any(token in basename.lower() for token in ("upload", "apply", "ping", "diag")):
            endpoints.append((path, http_post_fields(path, fields)))
    for web_root in web_roots:
        for path in files:
            try:
                rel = "/" + str(path.relative_to(web_root)).replace("\\", "/")
            except ValueError:
                continue
            lower = rel.lower()
            if not any(token in lower for token in ("upload", "config", "firmware", "fw", "diag", "ping", "reboot", "command", "cmd")):
                continue
            if path.suffix.lower() not in {".php", ".cgi", ".asp", ".xgi", ".sgi", ".txt"}:
                continue
            endpoints.append((rel, http_post_fields(rel, danger_fields_for_path(rel))))
    return endpoints


def danger_fields_for_path(path: str) -> dict[str, str]:
    lower = path.lower()
    if "upload" in lower or "firmware" in lower or "fw" in lower or "config" in lower:
        return {"configuration": "FUZZ", "file": "FUZZ", "submit": "Upload"}
    if "ping" in lower or "diag" in lower:
        return {"target": "FUZZ", "ping_ipaddr": "FUZZ", "submit": "Ping"}
    if "cmd" in lower or "command" in lower:
        return {"cmd": "FUZZ", "sysCmd": "FUZZ", "submit": "Apply"}
    if "reboot" in lower:
        return {"reboot": "FUZZ", "submit": "Apply"}
    return {"q": "FUZZ"}


def normalize_url(value: str) -> str | None:
    value = value.strip()
    if not value or value.startswith(("http://", "https://", "javascript:", "#", "mailto:")):
        return None
    if value.startswith("//"):
        return None
    if not value.startswith("/"):
        value = "/" + value
    return value.split("#", 1)[0]


def http_get(path: str) -> bytes:
    return (
        f"GET {path} HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "User-Agent: iotfuzz\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode()


def http_post(path: str, fields: list[str]) -> bytes:
    body = "&".join(f"{quote(k)}=FUZZ" for k in fields) or "q=FUZZ"
    return http_post_body(path, body)


def http_post_fields(path: str, fields: dict[str, str]) -> bytes:
    body = "&".join(f"{quote(k)}={quote(v)}" for k, v in fields.items()) or "q=FUZZ"
    return http_post_body(path, body)


def http_post_body(path: str, body: str) -> bytes:
    return (
        f"POST {path} HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "User-Agent: iotfuzz\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
        f"{body}"
    ).encode()


def hnap_post(action: str) -> bytes:
    body_text = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
        'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">\n'
        "  <soap:Body>\n"
        f'    <{action} xmlns="http://purenetworks.com/HNAP1/" />\n'
        "  </soap:Body>\n"
        "</soap:Envelope>\n"
    )
    body = body_text.encode()
    headers = (
        "POST /HNAP1/ HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "User-Agent: iotfuzz\r\n"
        'SOAPAction: "http://purenetworks.com/HNAP1/' + action + '"\r\n'
        "Content-Type: text/xml; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode()
    return headers + body


def safe_name(value: str) -> str:
    value = value.strip("/") or "root"
    value = re.sub(r"[^A-Za-z0-9_.-]+", "_", value)
    return value[:80] or "seed"
