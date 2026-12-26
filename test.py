#!/usr/bin/env python3

import argparse
import os
import signal
import subprocess
import sys
import time

from cli_utils import port_number, psk_key

# Process tracking
_spawned: list[subprocess.Popen] = []
_server_proc: subprocess.Popen | None = None
_shutdown_requested = False


def _terminate(proc: subprocess.Popen, sig=signal.SIGTERM) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.send_signal(sig)
    except OSError:
        pass


def _kill_all() -> None:
    """Forcefully stop any remaining child processes."""
    for proc in _spawned:
        _terminate(proc, signal.SIGTERM)
    time.sleep(0.4)
    for proc in _spawned:
        if proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                pass


def _graceful_shutdown() -> None:
    """Stop clients first, then let the server flush its final window."""
    global _server_proc
    clients = [proc for proc in _spawned if proc is not _server_proc]

    for proc in clients:
        _terminate(proc, signal.SIGINT)
    client_deadline = time.monotonic() + 1.0
    for proc in clients:
        if proc.poll() is not None:
            continue
        try:
            proc.wait(timeout=max(0.0, client_deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            _terminate(proc, signal.SIGTERM)

    if _server_proc is not None and _server_proc.poll() is None:
        _terminate(_server_proc, signal.SIGINT)
        try:
            _server_proc.wait(timeout=4.0)
        except subprocess.TimeoutExpired:
            _terminate(_server_proc, signal.SIGTERM)
            try:
                _server_proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                try:
                    _server_proc.kill()
                    _server_proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass

    # Ensure no client survived after the server exited.
    for proc in clients:
        if proc.poll() is None:
            _terminate(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass


def _sigint_handler(signum, frame) -> None:
    global _shutdown_requested
    _shutdown_requested = True


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Telemetry System Load Tester")
    parser.add_argument("num_clients", type=int, help="Number of clients")
    parser.add_argument("--dtls", action="store_true", default=False, help="Enable DTLS")
    parser.add_argument("--psk-id", default="weather_station", help="PSK identity")
    parser.add_argument("--psk-key", type=psk_key, default="telemetry_secret_key_2024", help="PSK secret")
    parser.add_argument("--server", default="127.0.0.1", help="Server IP")
    parser.add_argument("--port", type=port_number, default=5005, help="Server port")
    return parser.parse_args()


def validate_num_clients(n: int) -> None:
    if n < 1:
        print(f"Error: {n} clients invalid.")
        sys.exit(1)


def _script_dir() -> str:
    return os.path.dirname(os.path.abspath(__file__))


def _script(name: str) -> str:
    return os.path.join(_script_dir(), name)


def spawn_client(index: int, args: argparse.Namespace) -> subprocess.Popen:
    # Stagger DTLS launches slightly so handshakes do not all start at once.
    if args.dtls and index > 1:
        time.sleep(0.05)

    cmd = [sys.executable, _script("client.py"), "--server", args.server, "--port", str(args.port)]
    if args.dtls:
        cmd += ["--dtls", "--psk-id", args.psk_id, "--psk-key", args.psk_key]

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"   [CLIENT {index}] PID {proc.pid} launched")
    return proc


def spawn_server(args: argparse.Namespace) -> subprocess.Popen:
    # Launch server in foreground
    cmd = [sys.executable, _script("server.py"), "--port", str(args.port)]
    if args.dtls:
        cmd += ["--dtls", "--psk-id", args.psk_id, "--psk-key", args.psk_key]
    return subprocess.Popen(cmd)


def main() -> None:
    global _server_proc
    args = parse_args()
    validate_num_clients(args.num_clients)
    signal.signal(signal.SIGINT, _sigint_handler)
    signal.signal(signal.SIGTERM, _sigint_handler)

    mode = "DTLS" if args.dtls else "UDP"

    # Start server
    print(f"[TEST] Starting server ({mode})...")
    server_proc = spawn_server(args)
    _server_proc = server_proc
    _spawned.append(server_proc)

    # Wait for server bind
    boot_wait = 1.5 if args.dtls else 0.5
    time.sleep(boot_wait)

    server_rc = server_proc.poll()
    if server_rc is not None:
        print(f"[TEST] Error: server exited during startup (code {server_rc}).")
        _kill_all()
        sys.exit(server_rc if server_rc != 0 else 1)

    print(f"[TEST] Launching {args.num_clients} clients...")
    for i in range(1, args.num_clients + 1):
        if _shutdown_requested:
            break
        proc = spawn_client(i, args)
        _spawned.append(proc)

    if not _shutdown_requested:
        print(f"\n[TEST] Running. Target rate: {args.num_clients * 10} pkt/s")

    while server_proc.poll() is None and not _shutdown_requested:
        time.sleep(0.1)

    exit_code = 0
    if _shutdown_requested or server_proc.returncode == 0:
        if _shutdown_requested:
            print("\n[TEST] Shutting down...")
        _graceful_shutdown()
    else:
        exit_code = server_proc.returncode
        print(f"[TEST] Error: server exited unexpectedly (code {exit_code}).")
        _graceful_shutdown()

    print("[TEST] Done.")
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
