#!/usr/bin/env python3
"""client.py - connect to a host, type the code, pick a device, ssh into it.

Usage:
    python3 client.py HOST [PORT]

Flow:
  1. connect to HOST:PORT and receive {"code": ..., "devices": [...]}
  2. type the code (from the host) - only then the TUI opens
  3. the TUI lists all device names; type the right number
  4. the client sshs into the selected device
"""

import argparse
import json
import socket
import subprocess
import sys
import time
from urllib.parse import urlparse


def split_host_port(host):
    """Allow HOST to be an IP/hostname or a URL (e.g. a pinggy public URL)."""
    if "://" in host:
        u = urlparse(host)
        h = u.hostname or "127.0.0.1"
        port = u.port or (443 if u.scheme == "https" else 80)
        return h, port
    return host, None


def connect(host, port, tries=5, delay=1):
    last = None
    for _ in range(tries):
        try:
            s = socket.create_connection((host, port), timeout=2)
            s.settimeout(5)
            return s
        except OSError as e:
            last = e
            time.sleep(delay)
    raise last


def recv_info(sock):
    f = sock.makefile("r")
    line = f.readline()
    if not line:
        raise ConnectionError("host closed the connection without sending data")
    return json.loads(line)


def prompt_code(expected):
    while True:
        entered = input("Enter code: ").strip()
        if entered == expected:
            return
        print("Invalid code, try again.")


def select_device(devices):
    print("Available devices:")
    for i, d in enumerate(devices, 1):
        print("  {}. {}".format(i, d["name"]))
    while True:
        sel = input("Select number: ").strip()
        if sel.isdigit() and 1 <= int(sel) <= len(devices):
            return devices[int(sel) - 1]
        print("Invalid selection.")


def ssh_device(dev):
    cmd = ["ssh"]
    if dev.get("key"):
        cmd += ["-i", dev["key"]]
    port = dev.get("port", 22)
    if port and port != 22:
        cmd += ["-p", str(port)]
    host = dev["host"]
    user = dev.get("user")
    if user:
        host = "{}@{}".format(user, host)
    if dev.get("via"):
        cmd += ["-J", dev["via"]]
    cmd.append(host)
    # inherit stdio so the ssh session is interactive
    subprocess.Popen(cmd)


def main():
    ap = argparse.ArgumentParser(description="connect to host, type code, pick device, ssh")
    ap.add_argument("host", nargs="?", default="127.0.0.1", help="host to connect to (IP/hostname/URL)")
    ap.add_argument("port", nargs="?", type=int, default=None, help="port (default 9000, or from URL)")
    args = ap.parse_args()

    host, p = split_host_port(args.host)
    if args.port is not None:
        p = args.port
    if p is None:
        p = 9000

    try:
        sock = connect(host, p)
    except OSError as e:
        print("Cannot connect to {}:{}".format(host, p), file=sys.stderr)
        print(e, file=sys.stderr)
        sys.exit(1)

    try:
        info = recv_info(sock)
    except (ConnectionError, ValueError) as e:
        print("Bad response from host:", e, file=sys.stderr)
        sys.exit(1)

    code = info["code"]
    devices = info["devices"]

    prompt_code(code)

    dev = select_device(devices)
    ssh_device(dev)


if __name__ == "__main__":
    main()
