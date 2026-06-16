from __future__ import annotations

from pathlib import Path

from .util import make_executable


def write_boofuzz_script(host: str, port: int, out_path: Path) -> Path:
    script = f'''#!/usr/bin/env python3
from boofuzz import *

HOST = {host!r}
PORT = {port}


def main():
    session = Session(
        target=Target(connection=TCPSocketConnection(HOST, PORT)),
        sleep_time=0.05,
    )

    s_initialize("http_get")
    s_static("GET ")
    s_string("/", name="path")
    s_static(" HTTP/1.1\\r\\nHost: ")
    s_string(HOST, name="host")
    s_static("\\r\\nUser-Agent: ")
    s_string("iotfuzz", name="ua")
    s_static("\\r\\nAccept: */*\\r\\nConnection: close\\r\\n\\r\\n")

    s_initialize("http_post")
    s_static("POST ")
    s_string("/login.cgi", name="post_path")
    s_static(" HTTP/1.1\\r\\nHost: ")
    s_string(HOST, name="post_host")
    s_static("\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\nContent-Length: ")
    s_size("body", output_format="ascii", fuzzable=False)
    s_static("\\r\\nConnection: close\\r\\n\\r\\n")
    s_block_start("body")
    s_string("username=admin&password=admin", name="body_value")
    s_block_end("body")

    session.connect(s_get("http_get"))
    session.connect(s_get("http_post"))
    session.fuzz()


if __name__ == "__main__":
    main()
'''
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(script, encoding="utf-8", newline="\n")
    make_executable(out_path)
    return out_path


def write_afl_socket_harness(out_path: Path) -> Path:
    script = '''#!/usr/bin/env python3
import argparse
import socket
import sys


def main():
    parser = argparse.ArgumentParser(description="Send one AFL input to a TCP service.")
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("input", nargs="?", default="-")
    parser.add_argument("--timeout", type=float, default=2.0)
    args = parser.parse_args()

    data = sys.stdin.buffer.read() if args.input == "-" else open(args.input, "rb").read()
    with socket.create_connection((args.host, args.port), timeout=args.timeout) as sock:
        sock.settimeout(args.timeout)
        sock.sendall(data)
        try:
            sock.recv(4096)
        except socket.timeout:
            pass


if __name__ == "__main__":
    main()
'''
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(script, encoding="utf-8", newline="\n")
    make_executable(out_path)
    return out_path
