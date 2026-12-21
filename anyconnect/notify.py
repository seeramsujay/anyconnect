"""ntfy support: the host announces where it can be reached (never the code),
and the client can look that address up instead of you copying it around."""

from __future__ import annotations

import json
import queue
import shutil
import socket
import subprocess
import threading
import time
from typing import List, Optional, Tuple
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

DEFAULT_SERVER = "https://ntfy.sh"
ADDR_TAG = "anyconnect-addr"
EVENT_TAG = "anyconnect-event"
FAIL_NOTICE_INTERVAL = 60.0   # at most one "wrong code" notice per minute
HTTP_TIMEOUT = 8.0


def parse_topic(spec: str, server: Optional[str] = None) -> Tuple[str, str]:
    """``mytopic`` or ``https://server/mytopic`` -> (server, topic)."""
    spec = spec.strip()
    if "://" in spec:
        u = urlsplit(spec)
        topic = u.path.strip("/")
        base = "{}://{}".format(u.scheme, u.netloc)
    else:
        topic = spec
        base = (server or DEFAULT_SERVER).rstrip("/")
    if not topic or "/" in topic or any(c.isspace() for c in topic):
        raise ValueError("invalid ntfy topic {!r}".format(spec))
    return base, topic


def lan_ip() -> Optional[str]:
    """Best-effort address of this machine on the default route (no traffic sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("203.0.113.1", 9))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def publish(server: str, topic: str, title: str, message: str,
            tags: Optional[List[str]] = None, priority: int = 3) -> bool:
    """POST one notification. Never raises; returns whether it was sent."""
    headers = {"Title": title.encode("ascii", "replace").decode("ascii"),
               "Priority": str(priority),
               "User-Agent": "anyconnect"}
    if tags:
        headers["Tags"] = ",".join(tags)
    try:
        req = Request("{}/{}".format(server, quote(topic)), data=message.encode("utf-8"),
                      headers=headers, method="POST")
        with urlopen(req, timeout=HTTP_TIMEOUT) as r:
            return 200 <= r.status < 300
    except Exception:
        return False


last_error = ""


def _http_get(url: str) -> Optional[str]:
    """GET url. Falls back to the system curl when Python's own HTTPS fails
    (typically a macOS Python without CA certificates). Sets last_error."""
    global last_error
    try:
        with urlopen(Request(url, headers={"User-Agent": "anyconnect"}), timeout=HTTP_TIMEOUT) as r:
            return r.read(1 << 20).decode("utf-8", "replace")
    except Exception as e:
        last_error = "{}: {}".format(type(e).__name__, e)
    curl = shutil.which("curl")
    if curl:
        try:
            out = subprocess.run([curl, "-fsS", "--max-time", str(int(HTTP_TIMEOUT)), url],
                                 capture_output=True, timeout=HTTP_TIMEOUT + 5)
            if out.returncode == 0:
                return out.stdout[: 1 << 20].decode("utf-8", "replace")
            last_error += "; curl: " + out.stderr.decode("utf-8", "replace").strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def latest_address(server: str, topic: str, since: str = "all") -> Optional[str]:
    """The most recent address the host announced on this topic, or None."""
    global last_error
    last_error = ""
    raw = _http_get("{}/{}/json?poll=1&since={}".format(server, quote(topic), quote(since)))
    if raw is None:
        return None
    best: Optional[Tuple[int, str]] = None
    for line in raw.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if m.get("event") != "message" or ADDR_TAG not in (m.get("tags") or []):
            continue
        first = (m.get("message") or "").strip().split("\n", 1)[0].strip()
        if first and (best is None or m.get("time", 0) >= best[0]):
            best = (m.get("time", 0), first)
    return best[1] if best else None


class Notifier:
    """Fire-and-forget publisher: handshakes never wait on the network."""

    def __init__(self, server: str, topic: str):
        self.server = server
        self.topic = topic
        self._q: "queue.Queue[tuple]" = queue.Queue(maxsize=50)
        self._last_fail = 0.0
        self._lock = threading.Lock()
        threading.Thread(target=self._run, name="ntfy", daemon=True).start()

    def _run(self) -> None:
        while True:
            args = self._q.get()
            publish(self.server, self.topic, *args)

    def send(self, title: str, message: str, tags: Optional[List[str]] = None,
             priority: int = 3) -> None:
        try:
            self._q.put_nowait((title, message, tags, priority))
        except queue.Full:
            pass

    def announce(self, target: str, extra: str = "") -> None:
        """Tell subscribers where the host is. First line is the address."""
        self.send("anyconnect host online", target + ("\n" + extra if extra else ""),
                  [ADDR_TAG, "link"])

    def connected(self, peer: str) -> None:
        self.send("anyconnect: client connected", "{} authenticated".format(peer),
                  [EVENT_TAG, "white_check_mark"], priority=4)

    def wrong_code(self, peer: str, total: int) -> None:
        with self._lock:
            now = time.monotonic()
            if now - self._last_fail < FAIL_NOTICE_INTERVAL:
                return
            self._last_fail = now
        self.send("anyconnect: wrong code", "{} sent a wrong code ({} failed so far)".format(peer, total),
                  [EVENT_TAG, "warning"], priority=4)
