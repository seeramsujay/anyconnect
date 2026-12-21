import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from anyconnect import client, host, notify, protocol  # noqa: E402
from anyconnect.protocol import AuthError  # noqa: E402

DEVICES = [
    {"name": "alpha", "host": "10.0.0.1", "user": "root"},
    {"name": "beta", "host": "beta.lan", "port": 2222, "user": "pi",
     "key": "~/.ssh/id", "via": "jump@gw:22"},
]


def start_host(devices=DEVICES, max_failures=100, max_clients=8):
    code = protocol.gen_code()
    state = host.HostState(code, protocol.validate_devices(devices), max_clients, max_failures)
    srv = host.HostServer("127.0.0.1", 0, state)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, code, srv.server_address[1]


class Base(unittest.TestCase):
    def setUp(self):
        host.FAIL_DELAY = 0.0

    def run_host(self, **kw):
        srv, code, port = start_host(**kw)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return code, port


class CodeTests(unittest.TestCase):
    def test_code_format(self):
        for _ in range(200):
            c = protocol.gen_code()
            self.assertEqual(len(c), 8)
            self.assertTrue(c.isascii() and c.isalnum())
            self.assertTrue(protocol.is_valid_code(c))

    def test_normalize(self):
        self.assertEqual(protocol.normalize_code(" ab12-cd3o "), "AB12CD30")
        self.assertEqual(protocol.normalize_code("il"), "11")


class CodeFileTests(unittest.TestCase):
    def test_create_then_reuse(self):
        import stat
        import tempfile
        d = tempfile.mkdtemp()
        path = os.path.join(d, "sub", "code")
        c1 = host.load_or_create_code(path)
        self.assertTrue(protocol.is_valid_code(c1))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(host.load_or_create_code(path), c1)
        with open(path, "w") as f:
            f.write("bad")
        with self.assertRaises(ValueError):
            host.load_or_create_code(path)


class HandshakeTests(Base):
    def test_success(self):
        code, port = self.run_host()
        devs = client.fetch_devices("127.0.0.1", port, code)
        self.assertEqual([d["name"] for d in devs], ["alpha", "beta"])

    def test_lowercase_code_works(self):
        code, port = self.run_host()
        devs = client.fetch_devices("127.0.0.1", port, protocol.normalize_code(code.lower()))
        self.assertEqual(len(devs), 2)

    def test_wrong_code(self):
        code, port = self.run_host()
        wrong = "00000000" if code != "00000000" else "11111111"
        with self.assertRaises(AuthError):
            client.fetch_devices("127.0.0.1", port, wrong)

    def test_nothing_leaks_without_code(self):
        code, port = self.run_host()
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        data = s.recv(65536)
        s.close()
        self.assertNotIn(code.encode(), data)
        self.assertNotIn(b"10.0.0.1", data)
        self.assertNotIn(b"alpha", data)

    def test_lockout(self):
        code, port = self.run_host(max_failures=2)
        wrong = "00000000" if code != "00000000" else "11111111"
        for _ in range(2):
            with self.assertRaises(AuthError):
                client.fetch_devices("127.0.0.1", port, wrong)
        with self.assertRaises(client.Fatal):
            client.fetch_devices("127.0.0.1", port, code)

    def test_garbage_does_not_kill_host(self):
        code, port = self.run_host()
        for junk in (b"not json\n", b"{}\n", b"x" * 300000, b""):
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.recv(4096)
            try:
                s.sendall(junk)
                s.shutdown(socket.SHUT_WR)
                s.recv(4096)
            except OSError:
                pass
            s.close()
        self.assertEqual(len(client.fetch_devices("127.0.0.1", port, code)), 2)

    def test_concurrent_clients(self):
        code, port = self.run_host(max_clients=32)
        results, errors = [], []

        def worker():
            try:
                results.append(client.fetch_devices("127.0.0.1", port, code))
            except Exception as e:  # pragma: no cover
                errors.append(e)
        ts = [threading.Thread(target=worker) for _ in range(16)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 16)

    def test_old_host_detected(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def old_host():
            c, _ = srv.accept()
            c.sendall(json.dumps({"code": "abc", "devices": []}).encode() + b"\n")
            c.close()
        threading.Thread(target=old_host, daemon=True).start()
        with self.assertRaisesRegex(client.Fatal, "old"):
            client.fetch_devices("127.0.0.1", port, "AAAAAAAA", tries=1)
        srv.close()

    def test_impostor_host_rejected(self):
        """A host that does not know the code cannot feed us devices."""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def impostor():
            c, _ = srv.accept()
            ch = protocol.Channel(c)
            ch.send({"proto": protocol.PROTO, "salt": protocol.b64e(b"s" * 16),
                     "nonce": protocol.b64e(b"n" * 16)})
            ch.recv()
            ch.send({"type": "welcome", "proof": protocol.b64e(b"\0" * 32),
                     "box": protocol.b64e(b"x"), "tag": protocol.b64e(b"\0" * 32)})
            ch.close()
        threading.Thread(target=impostor, daemon=True).start()
        with self.assertRaisesRegex(client.Fatal, "impersonation"):
            client.fetch_devices("127.0.0.1", port, "AAAAAAAA", tries=1)
        srv.close()

    def test_connection_refused(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaises(client.Fatal):
            client.fetch_devices("127.0.0.1", port, "AAAAAAAA", tries=1)


class ValidationTests(unittest.TestCase):
    def test_rejects_option_injection(self):
        bad = [
            {"name": "x", "host": "-oProxyCommand=touch /tmp/pwn"},
            {"name": "x", "host": "a b"},
            {"name": "x", "host": "h", "user": "-oX"},
            {"name": "x", "host": "h", "via": "-oProxyCommand=x"},
            {"name": "x", "host": "h", "key": "-oX"},
            {"name": "x", "host": "h", "port": "22"},
            {"name": "x", "host": "h", "port": 70000},
            {"name": "x", "host": "h", "port": True},
            {"name": "\x1b[2J", "host": "h"},
            {"name": "", "host": "h"},
            {"name": "x", "host": "h", "typo": 1},
        ]
        for d in bad:
            with self.assertRaises(ValueError, msg=repr(d)):
                protocol.validate_devices([d])

    def test_duplicates_and_empty(self):
        with self.assertRaises(ValueError):
            protocol.validate_devices([{"name": "a", "host": "h"}] * 2)
        with self.assertRaises(ValueError):
            protocol.validate_devices([])

    def test_ipv6_host_ok(self):
        protocol.validate_devices([{"name": "v6", "host": "fe80::1%eth0"}])

    def test_ssh_command(self):
        devs = protocol.validate_devices(DEVICES)
        cmd = client.build_ssh_command(devs[1])
        self.assertEqual(cmd[-2:], ["--", "pi@beta.lan"])
        self.assertIn("-J", cmd)
        self.assertEqual(cmd[cmd.index("-p") + 1], "2222")
        self.assertEqual(cmd[cmd.index("-i") + 1], os.path.expanduser("~/.ssh/id"))
        self.assertNotIn("-p", client.build_ssh_command(devs[0]))


class RelayTests(Base):
    def echo_server(self):
        """A stand-in for sshd: sends a banner, then echoes upper-cased input."""
        ls = socket.socket()
        ls.bind(("127.0.0.1", 0))
        ls.listen(4)
        self.addCleanup(ls.close)

        def serve():
            while True:
                try:
                    c, _ = ls.accept()
                except OSError:
                    return

                def one(c=c):
                    c.sendall(b"SSH-2.0-fake\n")
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(d.upper())
                    c.close()
                threading.Thread(target=one, daemon=True).start()
        threading.Thread(target=serve, daemon=True).start()
        return ls.getsockname()[1]

    def run_proxy(self, port, code, device, data=b"hello\n"):
        env = dict(os.environ, PYTHONPATH=ROOT, ANYCONNECT_CODE=code)
        return subprocess.run(
            [sys.executable, "-m", "anyconnect", "client", "127.0.0.1", str(port),
             "--relay=" + device, "--retries", "1"],
            input=data, capture_output=True, env=env, timeout=60)

    def test_relay_carries_bytes_both_ways(self):
        echo = self.echo_server()
        code, port = self.run_host(devices=[{"name": "box", "host": "127.0.0.1", "port": echo}])
        out = self.run_proxy(port, code, "box", b"hello\n")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, b"SSH-2.0-fake\nHELLO\n")

    def test_relay_large_transfer(self):
        echo = self.echo_server()
        code, port = self.run_host(devices=[{"name": "box", "host": "127.0.0.1", "port": echo}])
        blob = b"abcdefgh" * 100000
        out = self.run_proxy(port, code, "box", blob)
        self.assertEqual(out.stdout, b"SSH-2.0-fake\n" + blob.upper())

    def test_relay_wrong_code(self):
        echo = self.echo_server()
        code, port = self.run_host(devices=[{"name": "box", "host": "127.0.0.1", "port": echo}])
        out = self.run_proxy(port, "AAAAAAAA", "box")
        self.assertNotEqual(out.returncode, 0)
        self.assertNotIn(b"SSH-2.0", out.stdout)

    def test_relay_unknown_device(self):
        echo = self.echo_server()
        code, port = self.run_host(devices=[{"name": "box", "host": "127.0.0.1", "port": echo}])
        out = self.run_proxy(port, code, "nope")
        self.assertNotEqual(out.returncode, 0)
        self.assertIn(b"unknown device", out.stderr)

    def test_relay_cannot_reach_device(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
        s.close()
        code, port = self.run_host(devices=[{"name": "box", "host": "127.0.0.1", "port": dead}])
        out = self.run_proxy(port, code, "box")
        self.assertNotEqual(out.returncode, 0)
        self.assertIn(b"cannot reach box", out.stderr)

    def test_device_list_still_works(self):
        code, port = self.run_host()
        self.assertEqual(len(client.fetch_devices("127.0.0.1", port, code)), 2)

    def test_ssh_command_uses_proxy_and_hides_code(self):
        dev = protocol.validate_devices(DEVICES)[0]
        cmd = client.build_ssh_command(dev, proxy="prog 1.2.3.4 9000 --relay=alpha")
        self.assertIn("ProxyCommand=prog 1.2.3.4 9000 --relay=alpha", cmd)


class TmuxTests(unittest.TestCase):
    def test_tmux_command(self):
        dev = protocol.validate_devices(DEVICES)[0]
        cmd = client.build_ssh_command(dev, tmux=True)
        self.assertIn("-t", cmd[:cmd.index("--")])
        self.assertEqual(cmd[cmd.index("--") + 1], "{}@{}".format(dev["user"], dev["host"]) if dev.get("user") else dev["host"])
        self.assertIn("tmux new-session -A", cmd[-1])
        self.assertNotIn("-t", client.build_ssh_command(dev))


class NtfyTests(unittest.TestCase):
    def test_parse_topic(self):
        self.assertEqual(notify.parse_topic("abc"), ("https://ntfy.sh", "abc"))
        self.assertEqual(notify.parse_topic("https://n.example/abc"), ("https://n.example", "abc"))
        with self.assertRaises(ValueError):
            notify.parse_topic("a/b")
        with self.assertRaises(ValueError):
            notify.parse_topic("")

    def test_announce_and_lookup(self):
        import http.server
        got, msgs = [], []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                got.append((self.path, self.headers["Tags"], body))
                msgs.append({"event": "message", "time": len(msgs) + 1,
                             "tags": self.headers["Tags"].split(","), "message": body})
                self.send_response(200); self.end_headers()

            def do_GET(self):
                data = "\n".join(json.dumps(m) for m in msgs).encode()
                self.send_response(200); self.end_headers(); self.wfile.write(data)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:{}".format(srv.server_port)
        try:
            n = notify.Notifier(base, "t0pic")
            n.announce("tcp://old.example:1")
            n.announce("tcp://new.example:2", "LAN: tcp://10.0.0.5:9000")
            deadline = time.time() + 5
            while len(got) < 2 and time.time() < deadline:
                time.sleep(0.05)
            self.assertEqual(notify.latest_address(base, "t0pic"), "tcp://new.example:2")
            n.wrong_code("1.2.3.4:5", 1)
            n.wrong_code("1.2.3.4:6", 2)  # rate limited
            time.sleep(0.5)
            self.assertEqual(sum("wrong code" in b for _, _, b in got), 1)
            self.assertFalse(any("TESTCODE" in b for _, _, b in got))
        finally:
            srv.shutdown()

    def test_unreachable_server_is_silent(self):
        self.assertFalse(notify.publish("http://127.0.0.1:1", "t", "x", "y"))
        self.assertIsNone(notify.latest_address("http://127.0.0.1:1", "t"))


class TargetTests(unittest.TestCase):
    def test_parse(self):
        p = client.parse_target
        self.assertEqual(p("1.2.3.4", None), ("1.2.3.4", 9000))
        self.assertEqual(p("1.2.3.4", 22), ("1.2.3.4", 22))
        self.assertEqual(p("box:1234", None), ("box", 1234))
        self.assertEqual(p("tcp://x.a.free.pinggy.link:41234", None), ("x.a.free.pinggy.link", 41234))
        self.assertEqual(p("[::1]:5000", None), ("::1", 5000))
        self.assertEqual(p("::1", None), ("::1", 9000))
        with self.assertRaises(client.Fatal):
            p("box:abc", None)


class CliTests(unittest.TestCase):
    """End-to-end through real processes."""

    def test_host_and_client_processes(self):
        env = dict(os.environ, PYTHONPATH=ROOT)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        h = subprocess.Popen([sys.executable, "-m", "anyconnect", "host", "--bind",
                              "--host", "127.0.0.1", "--port", str(port)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True)
        try:
            code = h.stdout.readline().strip()
            self.assertEqual(len(code), 8)
            time.sleep(0.2)
            out = subprocess.run(
                [sys.executable, os.path.join(ROOT, "client.py"), "127.0.0.1", str(port),
                 "--dry-run"],
                input="wrongcod\n{}\n2\n".format(code.lower()), capture_output=True,
                text=True, env=env, timeout=60)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("Invalid code", out.stdout)
            self.assertIn("server2", out.stdout)
            self.assertTrue(out.stdout.rstrip().endswith("-- root@127.0.0.1"), out.stdout)
        finally:
            h.terminate()
            rc = h.wait(10)
            h.stdout.close()
            h.stderr.close()
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
