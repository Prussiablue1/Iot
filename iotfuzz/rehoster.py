from __future__ import annotations

from pathlib import Path

from .analyzer import analyze_rootfs
from .models import WebService
from .util import make_executable


def generate_rehost_script(rootfs: Path, service: WebService | None, out_path: Path) -> Path:
    report = analyze_rootfs(rootfs)
    arch = report.architecture
    if service is None:
        service = report.web_services[0] if report.web_services else None
    if not arch:
        raise RuntimeError("Architecture not detected; cannot generate QEMU command.")
    if not service:
        raise RuntimeError("No web service found; pass a service path after analysis.")

    rootfs = rootfs.resolve()
    service_rel = "/" + str(service.path.resolve().relative_to(rootfs)).replace("\\", "/")
    args_list = list(service.guessed_args)
    profile = detect_dlink_httpd_profile(rootfs) if service.name == "httpd" and "-f" in args_list else None
    if profile:
        args_list = ["-f", "/var/run/iotfuzz_httpd.conf"]
    args = " ".join(shell_quote(arg) for arg in args_list)
    config_block = dlink_httpd_config_block(profile) if profile else ""
    xmldb_block = dlink_xmldb_block() if service.name == "httpd" and "-f" in service.guessed_args else ""
    script = f"""#!/usr/bin/env bash
set -euo pipefail

ROOTFS={shell_quote(str(rootfs))}
QEMU={shell_quote(arch.qemu)}
SERVICE={shell_quote(service_rel)}

echo "[*] Preparing rootfs runtime directories"
mkdir -p "$ROOTFS/proc" "$ROOTFS/dev" "$ROOTFS/tmp" "$ROOTFS/var/run"
chmod 1777 "$ROOTFS/tmp" || true
if [ "$(id -u)" -eq 0 ]; then
  [ -e "$ROOTFS/dev/null" ] || mknod -m 666 "$ROOTFS/dev/null" c 1 3
  [ -e "$ROOTFS/dev/zero" ] || mknod -m 666 "$ROOTFS/dev/zero" c 1 5
  [ -e "$ROOTFS/dev/random" ] || mknod -m 666 "$ROOTFS/dev/random" c 1 8
  [ -e "$ROOTFS/dev/urandom" ] || mknod -m 666 "$ROOTFS/dev/urandom" c 1 9
fi

{config_block}

if [ ! -x "$ROOTFS/usr/bin/$QEMU" ]; then
  if command -v "$QEMU" >/dev/null 2>&1; then
    sudo mkdir -p "$ROOTFS/usr/bin"
    sudo cp "$(command -v "$QEMU")" "$ROOTFS/usr/bin/$QEMU"
  else
    echo "Missing $QEMU. Install qemu-user-static." >&2
    exit 1
  fi
fi

{xmldb_block}

echo "[*] Starting $SERVICE under chroot"
echo "[*] If it daemonizes immediately, inspect ps/logs or try service args from startup scripts."
sudo chroot "$ROOTFS" "/usr/bin/$QEMU" "$SERVICE" {args}
"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(script, encoding="utf-8", newline="\n")
    make_executable(out_path)
    return out_path


def build_rehost_plan(rootfs: Path, service: WebService | None = None) -> dict:
    report = analyze_rootfs(rootfs)
    if service is None:
        service = report.web_services[0] if report.web_services else None
    profile = detect_dlink_httpd_profile(rootfs) if service and service.name == "httpd" else None
    interventions = []
    if profile:
        interventions.append(profile)
    if service and service.name == "httpd" and "-f" in service.guessed_args:
        interventions.append("qemu_chroot_httpd_config")
    if (rootfs / "usr" / "sbin" / "xmldb").exists():
        interventions.append("xmldb_runtime")
    return {
        "rootfs": str(rootfs.resolve()),
        "architecture": report.architecture.name if report.architecture else None,
        "qemu": report.architecture.qemu if report.architecture else None,
        "service": str(service.path.resolve()) if service else None,
        "service_name": service.name if service else None,
        "guessed_args": service.guessed_args if service else [],
        "profile": profile,
        "interventions": interventions,
        "web_roots": [str(p) for p in report.web_roots],
        "health_paths": suggest_health_paths(rootfs),
    }


def suggest_health_paths(rootfs: Path) -> list[str]:
    candidates = [
        "/pic/tail.gif",
        "/favicon.ico",
        "/",
        "/index.html",
        "/index.php",
    ]
    paths = []
    for path in candidates:
        rel = path.lstrip("/")
        if any((root / rel).exists() for root in (rootfs / "htdocs" / "web", rootfs / "www", rootfs / "web")):
            paths.append(path)
    return paths or ["/"]


def shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def detect_dlink_httpd_profile(rootfs: Path) -> str | None:
    if (rootfs / "etc" / "templates" / "httpd" / "httpd.php").exists() and (rootfs / "sbin" / "atp").exists():
        return "dlink_legacy_atp"
    if (rootfs / "htdocs" / "web").exists():
        return "dlink_hnap_phpcgi"
    if (rootfs / "www").exists():
        return "dlink_legacy_atp"
    return None


def dlink_httpd_config_block(profile: str | None) -> str:
    if profile == "dlink_legacy_atp":
        return dlink_legacy_atp_config_block()
    return dlink_hnap_phpcgi_config_block()


def dlink_hnap_phpcgi_config_block() -> str:
    return r'''echo "[*] Applying intervention: dlink_hnap_phpcgi httpd config"
cat > "$ROOTFS/var/run/iotfuzz_httpd.conf" <<'EOF'
Umask 026
PIDFile /var/run/httpd.pid
Tuning
{
    NumConnections 32
    BufSize 12288
    InputBufSize 4096
    ScriptBufSize 4096
    NumHeaders 100
    Timeout 30
    ScriptTimeout 30
}
Control
{
    Types
    {
        text/html { html htm }
        text/xml { xml }
        text/plain { txt }
        image/gif { gif }
        image/jpeg { jpg jpeg }
        text/css { css }
        application/javascript { js }
        application/octet-stream { * }
    }
    Specials
    {
        CGI { cgi }
    }
    External
    {
        /usr/sbin/phpcgi { php txt xml }
    }
}
Server
{
    ServerName "iotfuzz"
    ServerId "LAN-1"
    Family inet
    Address 0.0.0.0
    Port 8080
    Virtual
    {
        AnyHost
        Control
        {
            Alias /
            Location /htdocs/web
            IndexNames { index.php index.html }
            External
            {
                /usr/sbin/phpcgi { php txt xml }
            }
        }
        Control
        {
            Alias /HNAP1
            Location /htdocs/HNAP1
            IndexNames { index.hnap }
            External
            {
                /usr/sbin/hnap { hnap }
                /usr/sbin/phpcgi { php }
            }
        }
    }
}
EOF'''


def dlink_legacy_atp_config_block() -> str:
    return r'''echo "[*] Applying intervention: dlink_legacy_atp httpd config"
mkdir -p "$ROOTFS/var/etc" "$ROOTFS/var/proc/web"
cat > "$ROOTFS/var/run/iotfuzz_httpd.conf" <<'EOF'
Umask 026
Tuning {
    NumConnections 15
    BufSize 12288
    InputBufSize 4096
    ScriptBufSize 4096
    NumHeaders 100
    Timeout 60
    ScriptTimeout 60
    MaxUploadSize 3735552
}
PIDFile /var/run/httpd.pid
LogGMT On
Control {
    Types {
        text/html { html htm }
        text/xml { xml }
        text/plain { txt }
        image/gif { gif }
        image/jpeg { jpg jpeg }
        text/css { css }
        application/ocstream { * }
    }
    Specials {
        Dump { /dump }
        CGI { cgi }
        Imagemap { map }
        Redirect { url }
        Internal { _int torrent-add }
    }
    External {
        /sbin/atp { php txt }
        /sbin/xgi { xgi bin }
        /sbin/sgi { sgi }
        /usr/sbin/hnap { hnap }
    }
    IndexNames { index.php index.html }
}
Server {
    Port 8080
    Virtual {
        AnyHost
        Control {
            Alias /
            Location /www
            IndexNames { index.php index.html }
            External {
                /sbin/atp { php txt }
                /sbin/xgi { xgi bin }
                /sbin/sgi { sgi }
            }
        }
        Control {
            Alias /HNAP1
            Location /www/HNAP1
            External {
                /usr/sbin/hnap { hnap }
            }
            IndexNames { index.hnap }
        }
    }
}
EOF'''


def dlink_xmldb_block() -> str:
    return r'''if [ "$(id -u)" -eq 0 ]; then
  [ -e "$ROOTFS/dev/console" ] || touch "$ROOTFS/dev/console"
fi

echo "[*] Starting xmldb runtime database"
if [ -f "$ROOTFS/etc/config/image_sign" ]; then
  IMAGE_SIGN="$(cat "$ROOTFS/etc/config/image_sign")"
else
  IMAGE_SIGN="iotfuzz"
fi
if ! pgrep -f "qemu-.* /usr/sbin/xmldb .*${IMAGE_SIGN}" >/dev/null 2>&1; then
  rm -f "$ROOTFS/var/run/xmldb_sock"
  if [ "$(id -u)" -eq 0 ]; then
    nohup chroot "$ROOTFS" "/usr/bin/$QEMU" /usr/sbin/xmldb -n "$IMAGE_SIGN" -t >/tmp/iotfuzz_xmldb.log 2>&1 &
  else
    sudo nohup chroot "$ROOTFS" "/usr/bin/$QEMU" /usr/sbin/xmldb -n "$IMAGE_SIGN" -t >/tmp/iotfuzz_xmldb.log 2>&1 &
  fi
  for _ in $(seq 1 50); do
    if pgrep -f "qemu-.* /usr/sbin/xmldb .*${IMAGE_SIGN}" >/dev/null 2>&1 && [ -S "$ROOTFS/var/run/xmldb_sock" ]; then
      break
    fi
    sleep 0.1
  done
fi

echo "[*] Loading default xmldb nodes"
sudo chroot "$ROOTFS" "/usr/bin/$QEMU" /usr/sbin/xmldbc -L /etc/defnodes/defaultvalue.xml >/dev/null 2>&1 || true
sudo chroot "$ROOTFS" "/usr/bin/$QEMU" /usr/sbin/xmldbc -P /etc/defnodes/defaultvalue.php >/dev/null 2>&1 || true
sudo chroot "$ROOTFS" "/usr/bin/$QEMU" /usr/sbin/xmldbc -P /etc/defnodes/default_wifi.php > "$ROOTFS/var/default_wifi.xml" 2>/dev/null || true
sudo chroot "$ROOTFS" "/usr/bin/$QEMU" /usr/sbin/xmldbc -R /var/default_wifi.xml >/dev/null 2>&1 || true

echo "[*] Generating web session and HNAP auth files"
mkdir -p "$ROOTFS/var/session" "$ROOTFS/var/etc"
sudo chroot "$ROOTFS" "/usr/bin/$QEMU" /usr/sbin/xmldbc -P /etc/defnodes/S90sessions.php > "$ROOTFS/var/session/sesscfg" 2>/dev/null || true
sudo chroot "$ROOTFS" "/usr/bin/$QEMU" /usr/sbin/xmldbc -P /etc/services/HTTP/hnapasswd.php > "$ROOTFS/var/etc/hnapasswd" 2>/dev/null || true
sudo chroot "$ROOTFS" "/usr/bin/$QEMU" /usr/sbin/xmldbc -P /etc/templates/httpd/hnapasswd.php > "$ROOTFS/var/etc/hnapasswd" 2>/dev/null || true
chmod 600 "$ROOTFS/var/session/sesscfg" "$ROOTFS/var/etc/hnapasswd" 2>/dev/null || true'''
