"""Host: print a one-time code, serve the encrypted device list to clients
that prove they know it."""

from __future__ import annotations

import argparse
import hmac
import json
import logging
import os
import secrets
import signal
import socket
import socketserver
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from . import __version__
from .protocol import (
    NONCE_LEN, PROTO, SALT_LEN, Channel, ProtocolError, Session, b64d, b64e,
    derive_key, gen_code, tune_socket, validate_devices,
)

log = logging.getLogger("anyconnect.host")

# Default devices (override with --devices FILE).
DEFAULT_DEVICES = [
    {"name": "server1", "host": "127.0.0.1", "port": 22, "user": "root"},
    {"name": "server2", "host": "127.0.0.1", "port": 22, "user": "root"},
]

HANDSHAKE_TIMEOUT = 15.0
FAIL_DELAY = 1.0


def load_devices(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return validate_devices(data)


class HostState:
    """State shared by every connection handler."""

    def __init__(self, code: str, devices: List[Dict[str, Any]],
                 max_clients: int, max_failures: int):
        self.salt = secrets.token_bytes(SALT_LEN)
        self.master = derive_key(code, self.salt)
        self.payload = json.dumps({"devices": devices}).encode("utf-8")
        self.slots = threading.BoundedSemaphore(max_clients)
        self.max_failures = max_failures
        self.failures = 0
        self.lock = threading.Lock()
        self.locked_out = threading.Event()

    def record_failure(self) -> int:
        with self.lock:
            self.failures += 1
            if self.max_failures and self.failures >= self.max_failures:
                self.locked_out.set()
            return self.failures


class Handler(socketserver.BaseRequestHandler):
    server: "HostServer"

    def handle(self) -> None:
        st = self.server.state
        peer = "{}:{}".format(*self.client_address[:2])
        if not st.slots.acquire(blocking=False):
            log.warning("%s rejected: too many concurrent clients", peer)
            return
        try:
            self._handshake(st, peer)
        except (ProtocolError, ConnectionError, socket.timeout, OSError) as e:
            log.info("%s dropped: %s", peer, e)
        finally:
            st.slots.release()

    def _handshake(self, st: HostState, peer: str) -> None:
        sock: socket.socket = self.request
        sock.settimeout(HANDSHAKE_TIMEOUT)
        tune_socket(sock)
        ch = Channel(sock)
        try:
            if st.locked_out.is_set():
                ch.send({"proto": PROTO, "type": "denied",
                         "error": "host locked: too many failed attempts"})
                return
            nonce_s = secrets.token_bytes(NONCE_LEN)
            ch.send({"proto": PROTO, "salt": b64e(st.salt), "nonce": b64e(nonce_s)})

            msg = ch.recv()
            if msg.get("type") != "auth":
                raise ProtocolError("expected auth message")
            nonce_c = b64d(msg.get("nonce"), NONCE_LEN)
            proof = b64d(msg.get("proof"), 32)

            sess = Session(st.master, nonce_s, nonce_c)
            if not hmac.compare_digest(proof, sess.client_proof()):
                n = st.record_failure()
                log.warning("%s wrong code (%d failed attempt(s) total)", peer, n)
                time.sleep(FAIL_DELAY)  # slows down online guessing
                ch.send({"type": "denied", "error": "invalid code"})
                if st.locked_out.is_set():
                    log.error("too many failed attempts; refusing all clients. "
                              "Restart the host to get a new code.")
                return

            ct, tag = sess.seal(st.payload)
            ch.send({"type": "welcome", "proof": b64e(sess.server_proof()),
                     "box": b64e(ct), "tag": b64e(tag)})
            log.info("%s authenticated; device list sent", peer)
        finally:
            ch.close()


class HostServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, addr: str, port: int, state: HostState):
        self.state = state
        if ":" in addr:
            self.address_family = socket.AF_INET6
        super().__init__((addr, port), Handler, bind_and_activate=False)
        if self.address_family == socket.AF_INET6:
            try:  # "::" also accepts IPv4 clients
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except (OSError, AttributeError):
                pass
        try:
            self.server_bind()
            self.server_activate()
        except BaseException:
            self.server_close()
            raise


# --------------------------------------------------------------------------
# Tunnel
# --------------------------------------------------------------------------

def start_pinggy_tunnel(port: int, token: str = "", wait: float = 20.0) -> Optional[Any]:
    """Start a pinggy TCP tunnel to the local port and print its URL as a
    ``PUBLIC <url>`` line. Returns the tunnel object (keep a reference)."""
    try:
        import pinggy  # optional dependency
    except ImportError:
        log.error("pinggy is not installed (pip install pinggy); continuing without a tunnel")
        return None
    try:
        if hasattr(pinggy, "disable_log"):
            pinggy.disable_log()
        tunnel = pinggy.start_tunnel(forwardto="127.0.0.1:{}".format(port), type="tcp",
                                     token=token, autoreconnect=True)
    except Exception as e:  # SDK raises various types
        log.error("pinggy tunnel failed: %s", e)
        return None

    deadline = time.monotonic() + wait
    urls: List[str] = []
    while time.monotonic() < deadline:
        try:
            urls = list(getattr(tunnel, "urls", None) or [])
        except Exception:
            urls = []
        if urls:
            break
        time.sleep(0.25)
    tcp = [u for u in urls if u.startswith("tcp://")] or urls
    if tcp:
        print("PUBLIC {}".format(tcp[0]), flush=True)
    else:
        log.error("pinggy tunnel did not report a URL within %.0fs", wait)
    return tunnel


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser(prog: Optional[str] = None) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=prog, description="anyconnect host: share your devices behind a one-time code")
    ap.add_argument("--bind", action="store_true", help="start the host in bind mode")
    ap.add_argument("--host", default="0.0.0.0", metavar="ADDR",
                    help="address to bind (default 0.0.0.0; use :: for IPv4+IPv6)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("ANYCONNECT_PORT", 9000)),
                    help="TCP port to bind (default 9000)")
    ap.add_argument("--devices", metavar="FILE", help="JSON file with the device list")
    ap.add_argument("--tunnel", choices=["pinggy"], default=None,
                    help="also publish the port via a pinggy TCP tunnel")
    ap.add_argument("--pinggy-token", default=os.environ.get("PINGGY_TOKEN", ""),
                    help="pinggy token (or $PINGGY_TOKEN); free tunnels expire after 60 min")
    ap.add_argument("--max-clients", type=int, default=32, help="concurrent handshakes (default 32)")
    ap.add_argument("--max-failures", type=int, default=100,
                    help="lock the host after this many wrong codes (0 = never; default 100)")
    ap.add_argument("-v", "--verbose", action="store_true", help="log every connection")
    ap.add_argument("--version", action="version", version="anyconnect " + __version__)
    return ap


def main(argv: Optional[List[str]] = None, prog: Optional[str] = None) -> int:
    ap = build_parser(prog)
    args = ap.parse_args(argv)
    if not args.bind:
        ap.print_help()
        return 0

    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)

    if not 1 <= args.port <= 65535:
        ap.error("--port must be 1-65535")
    if args.max_clients < 1:
        ap.error("--max-clients must be >= 1")

    try:
        devices = load_devices(args.devices) if args.devices else validate_devices(DEFAULT_DEVICES)
    except (OSError, ValueError) as e:
        print("anyconnect: cannot load devices: {}".format(e), file=sys.stderr)
        return 2

    code = gen_code()
    state = HostState(code, devices, args.max_clients, args.max_failures)
    try:
        server = HostServer(args.host, args.port, state)
    except OSError as e:
        print("anyconnect: cannot bind {}:{}: {}".format(args.host, args.port, e.strerror or e),
              file=sys.stderr)
        return 1

    print(code, flush=True)  # line 1 of stdout: the code (exactly 8 ASCII chars)
    log.warning("listening on %s:%d with %d device(s)", args.host, args.port, len(devices))

    def _stop(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _stop)

    tunnel = start_pinggy_tunnel(args.port, args.pinggy_token) if args.tunnel == "pinggy" else None
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if tunnel is not None:
            try:
                tunnel.stop()
            except Exception:
                pass
    return 0
