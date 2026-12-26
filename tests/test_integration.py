import csv
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 0))
        return sock.getsockname()[1]


def wait_for_line(path, needle, timeout=3.0, count=1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.read_text(errors="replace").count(needle) >= count:
            return True
        time.sleep(0.05)
    return False


def stop(proc, sig=signal.SIGINT, timeout=4.0):
    if proc.poll() is None:
        proc.send_signal(sig)
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait()


class CliErrorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_script(self, name, *args, timeout=5):
        return subprocess.run(
            [sys.executable, str(REPO / name), *args],
            cwd=self.tmp.name,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def test_invalid_port_is_rejected_cleanly(self):
        for script in ("server.py", "client.py"):
            with self.subTest(script=script):
                result = self.run_script(script, "--port", "70000")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("port must be between 1 and 65535", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_test_py_invalid_port_does_not_report_success(self):
        result = self.run_script("test.py", "1", "--port", "70000")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("[TEST] Done.", result.stdout)

    def test_psk_key_length_is_validated(self):
        result = self.run_script("test.py", "1", "--dtls", "--psk-key", "a" * 33)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PSK key must be at most 32 bytes", result.stderr)

    def test_bind_conflict_is_reported(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", 0))
        port = sock.getsockname()[1]
        self.addCleanup(sock.close)

        result = self.run_script("server.py", "--port", str(port))
        self.assertEqual(result.returncode, 1)
        self.assertIn("cannot bind", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_test_py_fails_when_server_cannot_start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", 0))
        port = sock.getsockname()[1]
        self.addCleanup(sock.close)

        result = self.run_script("test.py", "1", "--port", str(port))
        self.assertEqual(result.returncode, 1)
        self.assertIn("server exited during startup", result.stdout)
        self.assertNotIn("[TEST] Done.", result.stdout)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = Path(self.tmp.name)

    def test_server_sigterm_flushes_and_overwrites_csv(self):
        (self.cwd / "telemetry.csv").write_text("stale data\n")
        port = free_udp_port()
        log_path = self.cwd / "server.log"
        log = open(log_path, "wb")
        self.addCleanup(log.close)
        proc = subprocess.Popen(
            [sys.executable, str(REPO / "server.py"), "--port", str(port)],
            cwd=self.cwd,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        self.addCleanup(lambda: stop(proc, signal.SIGKILL, timeout=1) if proc.poll() is None else None)
        self.assertTrue(wait_for_line(log_path, "Listening"))
        rc = stop(proc, signal.SIGTERM)
        log.close()
        self.assertEqual(rc, 0)
        text = log_path.read_text()
        self.assertIn("SIGTERM received", text)
        self.assertIn("FINAL FLUSH", text)
        self.assertIn("Shutdown complete", text)
        csv_text = (self.cwd / "telemetry.csv").read_text()
        self.assertNotIn("stale data", csv_text)
        self.assertEqual(len(csv_text.splitlines()), 1)

    def test_plain_client_ctrl_c_is_clean(self):
        port = free_udp_port()
        server_log = open(self.cwd / "server.log", "wb")
        server = subprocess.Popen(
            [sys.executable, str(REPO / "server.py"), "--port", str(port)],
            cwd=self.cwd,
            stdout=server_log,
            stderr=subprocess.STDOUT,
        )
        self.addCleanup(lambda: stop(server, signal.SIGKILL, timeout=1) if server.poll() is None else None)
        self.addCleanup(server_log.close)
        self.assertTrue(wait_for_line(self.cwd / "server.log", "Listening"))

        client_log_path = self.cwd / "client.log"
        client_log = open(client_log_path, "wb")
        self.addCleanup(client_log.close)
        client = subprocess.Popen(
            [sys.executable, "-u", str(REPO / "client.py"), "--port", str(port)],
            cwd=self.cwd,
            stdout=client_log,
            stderr=subprocess.STDOUT,
        )
        self.addCleanup(lambda: stop(client, signal.SIGKILL, timeout=1) if client.poll() is None else None)
        self.assertTrue(wait_for_line(client_log_path, "transmitting"))
        rc = stop(client, signal.SIGINT)
        client_log.close()
        self.assertEqual(rc, 0)
        text = client_log_path.read_text()
        self.assertIn("Shutting down", text)
        self.assertNotIn("Traceback", text)
        stop(server, signal.SIGTERM)
        server_log.close()


class DtlsConcurrencyTests(unittest.TestCase):
    def setUp(self):
        try:
            import mbedtls  # noqa: F401
        except ImportError:
            self.skipTest("python-mbedtls is not installed in this interpreter")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = Path(self.tmp.name)

    def test_six_concurrent_dtls_clients_all_connect(self):
        port = free_udp_port()
        server_log_path = self.cwd / "server.log"
        server_log = open(server_log_path, "wb")
        server = subprocess.Popen(
            [sys.executable, str(REPO / "server.py"), "--dtls", "--port", str(port)],
            cwd=self.cwd,
            stdout=server_log,
            stderr=subprocess.STDOUT,
        )
        self.addCleanup(lambda: stop(server, signal.SIGKILL, timeout=1) if server.poll() is None else None)
        self.addCleanup(server_log.close)
        self.assertTrue(wait_for_line(server_log_path, "Listening"))

        clients = []
        for index in range(6):
            log = open(self.cwd / f"client{index}.log", "wb")
            proc = subprocess.Popen(
                [sys.executable, str(REPO / "client.py"), "--dtls", "--port", str(port)],
                cwd=self.cwd,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            clients.append((proc, log))
            self.addCleanup(lambda p=proc: stop(p, signal.SIGKILL, timeout=1) if p.poll() is None else None)

        self.assertTrue(
            wait_for_line(server_log_path, "DTLS session established", timeout=5.0, count=6)
        )
        time.sleep(0.2)
        for proc, _ in clients:
            stop(proc, signal.SIGINT)
        server_rc = stop(server, signal.SIGTERM)
        for _, log in clients:
            log.close()
        server_log.close()

        self.assertEqual(server_rc, 0)
        server_text = server_log_path.read_text()
        self.assertEqual(server_text.count("DTLS session established"), 6)
        self.assertNotIn("DTLS handshake error", server_text)

        with (self.cwd / "telemetry.csv").open() as csv_file:
            rows = list(csv.DictReader(csv_file))
        self.assertEqual(len(rows), 6)
        self.assertEqual(len({row["client_id"] for row in rows}), 6)
        self.assertEqual({row["loss_percentage"] for row in rows}, {"0.0"})


if __name__ == "__main__":
    unittest.main()
