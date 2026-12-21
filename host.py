#!/usr/bin/env python3
"""host.py - bind-mode host.

Usage:
    python3 host.py --bind [--port PORT] [--devices FILE] [--tunnel pinggy]

What it does:
  * prints an 8-character ASCII code (one line on stdout)
  * binds a TCP server on all interfaces (0.0.0.0:PORT)
  * any client that connects receives {"code": ..., "devices": [...]}
"""

import argparse
import json
import secrets
import socket
import string
import sys
import threading


def gen_code():
    """Return a random code made of exactly 8 ASCII characters."""
    alphabet = string.ascii_letters + string.digits  # [A-Za-z0-9]
    return "".join(secrets.choice(alphabet) for _ in range(8))


# Default devices (edit or override with --devices FILE).
DEFAULT_DEVICES = [
    {"name": "server1", "host": "127.0.0.1", "port": 22, "user": "root"},
    {"name": "server2", "host": "127.0.0.1", "port": 22, "user": "root"},
]


def load_devices(path):
    with open(path, "r") as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = data.get("devices", data)
    return data


def try_pinggy_tunnel(port):
    """Best-effort pinggy tunnel (only TCP tunnels are supported by our protocol)."""
    try:
        import pinggy
    except ImportError:
        print("pinggy not installed; skipping tunnel", file=sys.stderr)
        return
    try:
        t = pinggy.start_tunnel(forwardto="127.0.0.1:{}".format(port), type="tcp")
        urls = getattr(t, "urls", None) or []
        if not urls and hasattr(t, "url"):
            urls = [t.url]
        if urls:
            print("PUBLIC {}".format(urls[0]), flush=True)
    except Exception as e:
        print("pinggy tunnel failed: {}".format(e), file=sys.stderr)


def handle_conn(conn, payload):
    try:
        conn.sendall(payload)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def serve(port, payload):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        t = threading.Thread(target=handle_conn, args=(conn, payload), daemon=True)
        t.start()


def main():
    ap = argparse.ArgumentParser(description="bind-mode host")
    ap.add_argument("--bind", action="store_true", help="start the host in bind mode")
    ap.add_argument("--port", type=int, default=9000, help="TCP port to bind (default 9000)")
    ap.add_argument("--devices", type=str, help="JSON file with the device list")
    ap.add_argument("--tunnel", choices=["pinggy"], default=None,
                    help="create a public tunnel (pinggy) to bypass firewalls")
    args = ap.parse_args()

    if not args.bind:
        ap.print_help()
        return

    devices = load_devices(args.devices) if args.devices else DEFAULT_DEVICES
    code = gen_code()
    print(code, flush=True)  # the code: exactly 8 ASCII characters

    if args.tunnel == "pinggy":
        try_pinggy_tunnel(args.port)

    payload = (json.dumps({"code": code, "devices": devices}) + "\n").encode()
    serve(args.port, payload)


if __name__ == "__main__":
    main()
