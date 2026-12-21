"""Client: enter the code, pick a device, ssh into it."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import __version__, notify
from .protocol import (
    DEFAULT_PORT, NONCE_LEN, PROTO, SALT_LEN, AuthError, Channel, ProtocolError,
    Session, b64d, b64e, derive_key, is_valid_code, normalize_code, tune_socket,
    validate_devices,
)


class Fatal(Exception):
    """An error that should end the client with a message."""


# --------------------------------------------------------------------------
# Target parsing and connecting
# --------------------------------------------------------------------------

def parse_target(target: str, port: Optional[int]) -> Tuple[str, int]:
    """Accept ``host``, ``host:port``, ``[v6]:port``, ``v6`` or a URL such as
    ``tcp://xyz.a.free.pinggy.link:12345``. An explicit port wins."""
    t = target.strip()
    host: Optional[str]
    p: Optional[int] = None
    if "://" in t:
        u = urlsplit(t)
        host = u.hostname
        try:
            p = u.port
        except ValueError:
            raise Fatal("invalid port in {!r}".format(target)) from None
        if p is None and u.scheme in ("http", "https"):
            p = 443 if u.scheme == "https" else 80
    elif t.startswith("["):
        end = t.find("]")
        if end < 0:
            raise Fatal("invalid address {!r}".format(target))
        host = t[1:end]
        rest = t[end + 1:]
        if rest.startswith(":") and rest[1:].isdigit():
            p = int(rest[1:])
    elif t.count(":") == 1:
        host, _, ps = t.partition(":")
        if not ps.isdigit():
            raise Fatal("invalid port in {!r}".format(target))
        p = int(ps)
    else:
        host = t  # plain hostname / IPv4 / bare IPv6
    if not host:
        raise Fatal("no host in {!r}".format(target))
    if port is not None:
        p = port
    p = DEFAULT_PORT if p is None else p
    if not 1 <= p <= 65535:
        raise Fatal("port must be 1-65535")
    return host, p


def connect(host: str, port: int, tries: int = 5, timeout: float = 10.0) -> socket.socket:
    """Connect with exponential backoff (0.5s, 1s, 2s, ...)."""
    delay = 0.5
    last: Optional[OSError] = None
    for attempt in range(tries):
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            s.settimeout(30.0)
            tune_socket(s)
            return s
        except socket.gaierror as e:
            # New tunnel hostnames can take a few seconds to show up in DNS.
            last = e
            if attempt + 1 == tries:
                raise Fatal("cannot resolve {}: {}".format(host, e.strerror or e)) from None
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
        except OSError as e:
            last = e
            if attempt + 1 < tries:
                time.sleep(delay)
                delay = min(delay * 2, 8.0)
    raise Fatal("cannot connect to {}:{}: {}".format(host, port, getattr(last, "strerror", None) or last))


# --------------------------------------------------------------------------
# Handshake
# --------------------------------------------------------------------------

def _client_handshake(ch: Channel, host: str, port: int, code: str) -> Tuple[Session, bytes]:
    """Prove we know the code, check the host knows it too. Returns the
    session and the decrypted device-list payload."""
    try:
        hello = ch.recv()
    except ProtocolError:
        raise Fatal("{}:{} is not an anyconnect host".format(host, port)) from None
    if hello.get("proto") != PROTO:
        if "code" in hello and "devices" in hello:
            raise Fatal("the host runs an old, insecure anyconnect version; upgrade it")
        raise Fatal("unsupported protocol {!r} (expected {})".format(hello.get("proto"), PROTO))
    if hello.get("type") == "denied":
        raise Fatal("host refused: {}".format(hello.get("error", "unknown reason")))

    salt = b64d(hello.get("salt"), SALT_LEN)
    nonce_s = b64d(hello.get("nonce"), NONCE_LEN)
    nonce_c = secrets.token_bytes(NONCE_LEN)
    sess = Session(derive_key(code, salt), nonce_s, nonce_c)
    ch.send({"type": "auth", "nonce": b64e(nonce_c), "proof": b64e(sess.client_proof())})

    reply = ch.recv()
    kind = reply.get("type")
    if kind == "denied":
        err = str(reply.get("error", "denied"))
        if err == "invalid code":
            raise AuthError(err)
        raise Fatal("host refused: {}".format(err))
    if kind != "welcome":
        raise ProtocolError("unexpected reply {!r}".format(kind))

    if not hmac.compare_digest(b64d(reply.get("proof"), 32), sess.server_proof()):
        raise Fatal("host failed to prove it knows the code; possible impersonation. Aborting.")
    return sess, sess.open(b64d(reply.get("box")), b64d(reply.get("tag"), 32))


def fetch_devices(host: str, port: int, code: str, tries: int = 5) -> List[Dict[str, Any]]:
    """Run one authenticated handshake. Raises AuthError on a wrong code."""
    sock = connect(host, port, tries=tries)
    ch = Channel(sock)
    try:
        _, plain = _client_handshake(ch, host, port, code)
        try:
            return validate_devices(json.loads(plain.decode("utf-8")), strict=False)
        except (ValueError, UnicodeDecodeError) as e:
            raise Fatal("host sent an invalid device list: {}".format(e)) from None
    except (ConnectionError, socket.timeout) as e:
        raise Fatal("connection lost: {}".format(e)) from None
    except ProtocolError as e:
        raise Fatal("protocol error: {}".format(e)) from None
    finally:
        ch.close()


def run_relay(host: str, port: int, code: str, device: str, tries: int = 5) -> int:
    """ssh ProxyCommand: authenticate with the host, ask it to open a
    connection to DEVICE, then carry stdin/stdout over it. The host reaches
    the device from its own network, so the client needs no route to it."""
    sock = connect(host, port, tries=tries)
    ch = Channel(sock)
    try:
        sess, _ = _client_handshake(ch, host, port, code)
        ch.send({"type": "open", "device": device, "mac": b64e(sess.open_mac(device))})
        reply = ch.recv()
        if reply.get("type") != "ready":
            raise Fatal("host: {}".format(reply.get("error", "refused")))
        sock.settimeout(None)
        tune_socket(sock)
        rf = ch._rf

        def stdin_to_sock() -> None:
            try:
                while True:
                    data = os.read(0, 65536)
                    if not data:
                        break
                    sock.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        threading.Thread(target=stdin_to_sock, daemon=True).start()
        while True:
            data = rf.read1(65536)
            if not data:
                break
            os.write(1, data)
        return 0
    except AuthError:
        raise Fatal("wrong code") from None
    except (ConnectionError, socket.timeout) as e:
        raise Fatal("connection lost (does the host support relaying? upgrade it): {}".format(e)) from None
    except ProtocolError as e:
        raise Fatal("protocol error: {}".format(e)) from None
    finally:
        ch.close()


# --------------------------------------------------------------------------
# TUI
# --------------------------------------------------------------------------

def _ask(prompt: str) -> str:
    try:
        return input(prompt)
    except EOFError:
        raise KeyboardInterrupt from None


def prompt_code() -> str:
    while True:
        code = normalize_code(_ask("Enter code: "))
        if is_valid_code(code):
            return code
        print("A code is 8 characters (letters and digits). Try again.")


def _safe(s: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in s)


def select_device(devices: List[Dict[str, Any]]) -> Dict[str, Any]:
    width = len(str(len(devices)))
    print("\nAvailable devices:")
    for i, d in enumerate(devices, 1):
        target = "{}{}".format(d["user"] + "@" if d.get("user") else "", d["host"])
        if d.get("port", 22) != 22:
            target += ":{}".format(d["port"])
        via = "  via {}".format(d["via"]) if d.get("via") else ""
        print("  {:>{w}}. {:<20} {}{}".format(i, _safe(d["name"]), _safe(target), _safe(via), w=width))
    print()
    while True:
        sel = _ask("Select number (q to quit): ").strip()
        if sel.lower() in ("q", "quit", "exit"):
            raise KeyboardInterrupt
        if sel.isdigit() and 1 <= int(sel) <= len(devices):
            return devices[int(sel) - 1]
        matches = [d for d in devices if d["name"].lower() == sel.lower()]
        if len(matches) == 1:
            return matches[0]
        print("Invalid selection: enter 1-{} or a device name.".format(len(devices)))


# --------------------------------------------------------------------------
# SSH
# --------------------------------------------------------------------------

# Attach to (or create) a tmux session on the device so work survives a
# dropped connection; fall back to a normal login shell without tmux.
TMUX_REMOTE = ('command -v tmux >/dev/null 2>&1 && exec tmux new-session -A -s anyconnect '
               '|| exec "${SHELL:-sh}" -l')


def self_command() -> List[str]:
    """Command line that runs this client again (for ssh's ProxyCommand)."""
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "-m", "anyconnect", "client"]


def build_ssh_command(dev: Dict[str, Any], extra: Optional[List[str]] = None,
                      tmux: bool = False, proxy: Optional[str] = None) -> List[str]:
    cmd = ["ssh",
           "-o", "ConnectTimeout=15",
           "-o", "ServerAliveInterval=30",
           "-o", "ServerAliveCountMax=3"]
    if dev.get("key"):
        cmd += ["-i", os.path.expanduser(dev["key"])]
    if dev.get("port", 22) != 22:
        cmd += ["-p", str(dev["port"])]
    if dev.get("via"):
        cmd += ["-J", dev["via"]]
    if proxy:
        cmd += ["-o", "ProxyCommand=" + proxy]
    if extra:
        cmd += extra
    dest = dev["host"]
    if dev.get("user"):
        dest = "{}@{}".format(dev["user"], dest)
    if tmux:
        cmd.append("-t")
    cmd += ["--", dest]  # "--": dest can never be parsed as an option
    if tmux:
        cmd.append(TMUX_REMOTE)
    return cmd


def run_ssh(cmd: List[str]) -> int:
    exe = shutil.which(cmd[0])
    if exe is None:
        raise Fatal("ssh not found in PATH; install an OpenSSH client")
    sys.stdout.flush()
    sys.stderr.flush()
    if os.name == "posix":
        os.execv(exe, cmd)  # replace this process: ssh gets the terminal directly
    return subprocess.call([exe] + cmd[1:])


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser(prog: Optional[str] = None) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=prog, description="anyconnect client: enter the host's code, pick a device, ssh in")
    ap.add_argument("host", nargs="?", default=None,
                    help="host to connect to: IP, hostname, host:port or tcp:// URL "
                         "(default: the latest address from --ntfy, else 127.0.0.1)")
    ap.add_argument("port", nargs="?", type=int, default=None, help="port (default 9000, or from URL)")
    ap.add_argument("-d", "--device", metavar="NAME|N", help="connect to this device without the menu")
    ap.add_argument("-n", "--dry-run", action="store_true", help="print the ssh command instead of running it")
    ap.add_argument("--tmux", action="store_true",
                    default=os.environ.get("ANYCONNECT_TMUX", "") not in ("", "0"),
                    help="run tmux on the device (attach or create session 'anyconnect') so the "
                         "session survives disconnects; plain shell if tmux is missing "
                         "($ANYCONNECT_TMUX=1 to make this the default)")
    ap.add_argument("--ntfy", metavar="TOPIC", default=os.environ.get("ANYCONNECT_NTFY", ""),
                    help="look up the host's latest address on this ntfy topic when HOST is omitted")
    ap.add_argument("--ntfy-server", default=os.environ.get("ANYCONNECT_NTFY_SERVER", notify.DEFAULT_SERVER))
    ap.add_argument("--direct", action="store_true",
                    help="ssh straight to the device instead of through the host "
                         "(only works if you can reach the device's own address)")
    ap.add_argument("--relay", metavar="DEVICE", help=argparse.SUPPRESS)
    ap.add_argument("--ssh-arg", action="append", default=[], metavar="ARG",
                    help="extra argument for ssh (repeatable), e.g. --ssh-arg=-A")
    ap.add_argument("--retries", type=int, default=5, help="connection attempts (default 5)")
    ap.add_argument("--version", action="version", version="anyconnect " + __version__)
    return ap


def _pick(devices: List[Dict[str, Any]], want: str) -> Dict[str, Any]:
    if want.isdigit() and 1 <= int(want) <= len(devices):
        return devices[int(want) - 1]
    for d in devices:
        if d["name"].lower() == want.lower():
            return d
    raise Fatal("no device {!r}; available: {}".format(want, ", ".join(d["name"] for d in devices)))


def main(argv: Optional[List[str]] = None, prog: Optional[str] = None) -> int:
    args = build_parser(prog).parse_args(argv)
    try:
        target = args.host
        if target is None and args.ntfy:
            try:
                nserver, topic = notify.parse_topic(args.ntfy, args.ntfy_server)
            except ValueError as e:
                raise Fatal(str(e)) from None
            target = notify.latest_address(nserver, topic)
            if not target and notify.last_error:
                raise Fatal("cannot reach ntfy ({}). Check your network or pass the "
                            "host address directly.".format(notify.last_error))
            if not target:
                raise Fatal("no address found on the ntfy topic yet (is the host running "
                            "with --ntfy? ntfy.sh keeps messages 12 hours)")
            print("Host address from ntfy: {}".format(target), flush=True)
        host, port = parse_target(target or "127.0.0.1", args.port)

        if args.relay:  # run by ssh as its ProxyCommand; the code comes from the environment
            env_code = os.environ.get("ANYCONNECT_CODE")
            if not env_code:
                raise Fatal("--relay needs $ANYCONNECT_CODE")
            return run_relay(host, port, normalize_code(env_code), args.relay, max(1, args.retries))

        env_code = os.environ.get("ANYCONNECT_CODE")
        attempts = 0
        while True:
            if env_code and attempts == 0:
                code = normalize_code(env_code)
            else:
                code = prompt_code()
            attempts += 1
            try:
                devices = fetch_devices(host, port, code, tries=max(1, args.retries))
                break
            except AuthError:
                if env_code and attempts == 1:
                    print("ANYCONNECT_CODE is wrong.", file=sys.stderr)
                    if not sys.stdin.isatty():
                        return 1
                else:
                    print("Invalid code, try again.")
                if attempts >= 5:
                    raise Fatal("too many wrong codes")

        dev = _pick(devices, args.device) if args.device else select_device(devices)
        proxy = None
        if not args.direct and not dev.get("via"):
            # Route ssh through the host: it opens the connection to the device
            # from its own network. The code goes by environment, not argv.
            os.environ["ANYCONNECT_CODE"] = code
            proxy = " ".join(shlex.quote(c) for c in self_command() + [
                host, str(port), "--relay=" + dev["name"]])
        cmd = build_ssh_command(dev, args.ssh_arg, tmux=args.tmux, proxy=proxy)
        if args.dry_run:
            print(" ".join(shlex.quote(c) for c in cmd))
            return 0
        print("Connecting to {}...".format(_safe(dev["name"])), flush=True)
        return run_ssh(cmd)
    except Fatal as e:
        print("anyconnect: {}".format(e), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print()
        return 130
