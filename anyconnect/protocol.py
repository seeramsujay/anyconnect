"""Wire protocol, crypto and validation shared by host and client.

Protocol ``anyconnect/2`` (newline-delimited JSON over TCP)::

    host   -> client  {"proto": "anyconnect/2", "salt": B64, "nonce": B64}
    client -> host    {"type": "auth", "nonce": B64, "proof": B64}
    host   -> client  {"type": "welcome", "proof": B64, "box": B64, "tag": B64}
                   or {"type": "denied", "error": "..."}

The 8-character code never crosses the wire. Both sides derive
``K = scrypt(code, salt)``. The salt is random per host session, so the key
is computed once on the host and once per attempt on the client.

* The client proves it knows the code: ``HMAC(K_auth, "client" | ns | nc)``.
* The host proves it too: ``HMAC(K_auth, "server" | ns | nc)``. This stops a
  fake host from sending the client a device list of its choosing.
* The device list is encrypted with an HMAC-SHA256 counter-mode keystream
  and authenticated with encrypt-then-MAC, using per-connection keys.

A passive eavesdropper can only brute-force the code offline through scrypt,
at about 2^40 guesses x 16 MiB each, while the code is valid for the life of
one host session only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import socket
import threading
from typing import Any, Dict, List, Optional, Tuple

PROTO = "anyconnect/2"
DEFAULT_PORT = 9000
MAX_LINE = 256 * 1024  # hard cap for one protocol message

# Crockford base32: no I, L, O or U, so codes are hard to misread.
CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CODE_LEN = 8

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SALT_LEN = 16
NONCE_LEN = 16


class ProtocolError(Exception):
    """The peer sent something malformed or unexpected."""


class AuthError(Exception):
    """Authentication failed (wrong code or host could not prove itself)."""


# --------------------------------------------------------------------------
# Codes
# --------------------------------------------------------------------------

def gen_code() -> str:
    """Return a random code of exactly 8 ASCII characters (40 bits)."""
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LEN))


_CODE_FIXUPS = str.maketrans({"I": "1", "L": "1", "O": "0"})


def normalize_code(raw: str) -> str:
    """Canonicalise user input: case-insensitive, ignore spaces and dashes,
    and map the commonly confused letters I/L/O to 1/1/0."""
    s = re.sub(r"[\s\-_]", "", raw).upper().translate(_CODE_FIXUPS)
    return s


def is_valid_code(code: str) -> bool:
    return len(code) == CODE_LEN and all(c in CODE_ALPHABET for c in code)


# --------------------------------------------------------------------------
# Crypto
# --------------------------------------------------------------------------

def derive_key(code: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        code.encode("ascii"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
        maxmem=64 * 1024 * 1024, dklen=32,
    )


def _hm(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


class Session:
    """Per-connection keys derived from the master key and both nonces."""

    def __init__(self, master: bytes, nonce_s: bytes, nonce_c: bytes):
        self._auth = _hm(master, b"anyconnect/2 auth")
        self._enc = _hm(master, b"anyconnect/2 enc", nonce_s, nonce_c)
        self._mac = _hm(master, b"anyconnect/2 mac", nonce_s, nonce_c)
        self._ns = nonce_s
        self._nc = nonce_c

    def client_proof(self) -> bytes:
        return _hm(self._auth, b"client", self._ns, self._nc)

    def server_proof(self) -> bytes:
        return _hm(self._auth, b"server", self._ns, self._nc)

    def _keystream(self, n: int) -> bytes:
        out = bytearray()
        ctr = 0
        while len(out) < n:
            out += _hm(self._enc, ctr.to_bytes(8, "big"))
            ctr += 1
        return bytes(out[:n])

    def open_mac(self, device: str) -> bytes:
        """Proof, bound to this session, that the client asks for this device."""
        return _hm(self._mac, b"open", device.encode("utf-8"))

    def seal(self, plaintext: bytes) -> Tuple[bytes, bytes]:
        ks = self._keystream(len(plaintext))
        ct = bytes(a ^ b for a, b in zip(plaintext, ks))
        return ct, _hm(self._mac, ct)

    def open(self, ct: bytes, tag: bytes) -> bytes:
        if not hmac.compare_digest(_hm(self._mac, ct), tag):
            raise AuthError("device list failed integrity check")
        ks = self._keystream(len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks))


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: Any, expect_len: Optional[int] = None) -> bytes:
    if not isinstance(s, str):
        raise ProtocolError("expected base64 string")
    try:
        b = base64.b64decode(s.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as e:
        raise ProtocolError("invalid base64: {}".format(e)) from None
    if expect_len is not None and len(b) != expect_len:
        raise ProtocolError("bad field length")
    return b


# --------------------------------------------------------------------------
# Framing
# --------------------------------------------------------------------------

class Channel:
    """Newline-delimited JSON over a socket, with a hard size cap."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self._rf = sock.makefile("rb")

    def send(self, obj: Dict[str, Any]) -> None:
        data = json.dumps(obj, separators=(",", ":")).encode("utf-8") + b"\n"
        self.sock.sendall(data)

    def recv(self) -> Dict[str, Any]:
        line = self._rf.readline(MAX_LINE + 1)
        if not line:
            raise ConnectionError("peer closed the connection")
        if len(line) > MAX_LINE or not line.endswith(b"\n"):
            raise ProtocolError("message too large or truncated")
        try:
            obj = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            raise ProtocolError("invalid JSON: {}".format(e)) from None
        if not isinstance(obj, dict):
            raise ProtocolError("expected a JSON object")
        return obj

    def close(self) -> None:
        for c in (self._rf, self.sock):
            try:
                c.close()
            except OSError:
                pass


def _shut(sock: socket.socket, how: int = socket.SHUT_WR) -> None:
    try:
        sock.shutdown(how)
    except OSError:
        pass


def pump(a: socket.socket, a_reader: Any, b: socket.socket) -> None:
    """Copy bytes both ways between sockets a and b until one side closes.
    a_reader is a buffered reader on a, so bytes it already read are not lost."""
    def forward() -> None:
        try:
            while True:
                data = a_reader.read1(65536)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        finally:
            _shut(b)

    t = threading.Thread(target=forward, daemon=True)
    t.start()
    try:
        while True:
            data = b.recv(65536)
            if not data:
                break
            a.sendall(data)
    except OSError:
        pass
    finally:
        _shut(a)
    t.join(30)


def tune_socket(sock: socket.socket) -> None:
    """Enable TCP keepalive (and tighten it where the OS allows)."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for opt, val in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
            if hasattr(socket, opt):
                sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
    except OSError:
        pass


# --------------------------------------------------------------------------
# Device validation (used by the host at startup and by the client on receipt)
# --------------------------------------------------------------------------

_HOST_RE = re.compile(r"^[A-Za-z0-9._%:\[\]-]{1,253}$")
_USER_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._@-]{0,63}$")
_VIA_RE = re.compile(r"^[A-Za-z0-9._%:@\[\],-]{1,1024}$")
_ALLOWED = {"name", "host", "port", "user", "key", "via"}


def _bad(i: int, msg: str) -> ValueError:
    return ValueError("device #{}: {}".format(i + 1, msg))


def validate_device(d: Any, i: int = 0, strict: bool = True) -> Dict[str, Any]:
    """Validate one device and return a normalised copy.

    Every field ends up in ssh's argv, so anything that could be parsed as
    an option (leading '-') or that contains odd characters is rejected.
    """
    if not isinstance(d, dict):
        raise _bad(i, "must be an object")
    extra = set(d) - _ALLOWED
    if extra and strict:
        raise _bad(i, "unknown field(s): {}".format(", ".join(sorted(extra))))

    name = d.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 64:
        raise _bad(i, "'name' must be a non-empty string (max 64 chars)")
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise _bad(i, "'name' contains control characters")

    host = d.get("host")
    if not isinstance(host, str) or not _HOST_RE.match(host) or host.startswith("-"):
        raise _bad(i, "'host' is missing or invalid")

    out: Dict[str, Any] = {"name": name.strip(), "host": host}

    port = d.get("port", 22)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise _bad(i, "'port' must be an integer 1-65535")
    out["port"] = port

    user = d.get("user")
    if user is not None:
        if not isinstance(user, str) or not _USER_RE.match(user):
            raise _bad(i, "'user' is invalid")
        out["user"] = user

    key = d.get("key")
    if key is not None:
        if (not isinstance(key, str) or not key or key.startswith("-")
                or "\x00" in key or len(key) > 4096):
            raise _bad(i, "'key' must be a file path")
        out["key"] = key

    via = d.get("via")
    if via is not None:
        if not isinstance(via, str) or not _VIA_RE.match(via) or via.startswith("-"):
            raise _bad(i, "'via' is invalid (expected [user@]host[:port][,...])")
        out["via"] = via

    return out


def validate_devices(data: Any, strict: bool = True) -> List[Dict[str, Any]]:
    if isinstance(data, dict) and "devices" in data:
        data = data["devices"]
    if not isinstance(data, list):
        raise ValueError("device list must be a JSON array (or {\"devices\": [...]})")
    if not data:
        raise ValueError("device list is empty")
    if len(data) > 1000:
        raise ValueError("too many devices (max 1000)")
    devices = [validate_device(d, i, strict) for i, d in enumerate(data)]
    seen = set()
    for i, d in enumerate(devices):
        if d["name"] in seen:
            raise _bad(i, "duplicate name {!r}".format(d["name"]))
        seen.add(d["name"])
    return devices
