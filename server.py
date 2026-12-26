#!/usr/bin/env python3
"""
server.py — Telemetry Aggregation Server

Listens for JSON-encoded weather telemetry datagrams sent by one or more
client.py instances over plain UDP **or** DTLS-encrypted UDP (RFC 6347).

Architecture overview
---------------------
  ┌──────────────┐    UDP / DTLS    ┌──────────────────────────────────────┐
  │  client.py   │ ───────────────► │               server.py              │
  │ (N instances)│                  │  Catcher thread  │  Aggregator thread │
  └──────────────┘                  │  (recvfrom loop) │  (tumbling window) │
                                    │        ↓          │         ↓          │
                                    │   active_bucket   │   CSV + console    │
                                    └──────────────────────────────────────┘

Key design choices
------------------
- **Dual transport**:  The same JSON payload and aggregation logic is reused
  for both plain UDP and DTLS; only the socket type differs.
- **Tumbling windows**: Every WINDOW_SECONDS seconds the aggregator drains the
  in-memory bucket, computes per-client statistics, appends them to a CSV, and
  prints a formatted report.  The bucket is protected by a threading.Lock to
  avoid data races between the catcher and aggregator threads.
- **Packet-loss estimation**: Because UDP is connectionless there is no built-in
  delivery guarantee.  The server infers loss by comparing the range of observed
  sequence numbers (max_seq − min_seq + 1) against the count of packets actually
  received in each window.
- **DTLS cookie exchange (RFC 6347 §4.2.1)**: The server issues a
  HelloVerifyRequest on the first ClientHello to prove the client's IP address
  before completing the handshake, mitigating UDP source-spoofing / DoS.
"""

import argparse
import copy
import csv
import json
import math
import signal
import socket
import sys
import threading
import time

from cli_utils import port_number, psk_key

try:
    from mbedtls.tls import (
        DTLSConfiguration,
        HandshakeStep,
        HelloVerifyRequest,
        ServerContext,
        WantReadError,
        WantWriteError,
    )
except ImportError:
    DTLSConfiguration = ServerContext = HandshakeStep = None
    HelloVerifyRequest = WantReadError = WantWriteError = None

# General config
BIND_IP         = "0.0.0.0"
BIND_PORT       = 5005
BUFFER_SIZE     = 4096
WINDOW_SECONDS  = 5
CSV_FILE        = "telemetry.csv"

# DTLS PSK config
DEFAULT_PSK_ID  = "weather_station"
DEFAULT_PSK_KEY = "telemetry_secret_key_2024"

# Shared state
active_bucket: dict[str, list[dict]] = {}
bucket_lock = threading.Lock()

# Client registry
naming_registry: dict[tuple, str] = {}
hostname_counts: dict[str, int] = {}

# Shutdown flag
shutdown_requested = threading.Event()

def resolve_client_id(hostname: str, addr: tuple) -> str:
    """Return a stable, unique display name for a (hostname, IP, port) triplet.

    Multiple clients on the same machine share the same hostname reported by
    socket.gethostname().  This function disambiguates them by appending a
    monotonically increasing suffix (e.g. "fedora", "fedora-1", "fedora-2").
    The mapping is memoised in naming_registry so the same address always gets
    the same label across windows.
    """
    key = (hostname, addr[0], addr[1])
    if key in naming_registry:
        return naming_registry[key]

    if hostname not in hostname_counts:
        # First client seen with this hostname — no suffix needed
        hostname_counts[hostname] = 0
        client_id = hostname
    else:
        # Subsequent clients from the same hostname get a numeric suffix
        hostname_counts[hostname] += 1
        client_id = f"{hostname}-{hostname_counts[hostname]}"

    naming_registry[key] = client_id
    return client_id

def catcher_loop(sock: socket.socket) -> None:
    """Plain-UDP receive loop (runs in the Catcher daemon thread).

    Uses a short 0.5 s recvfrom() timeout so the loop can periodically check
    shutdown_requested and exit cleanly without blocking forever.
    """
    while not shutdown_requested.is_set():
        try:
            sock.settimeout(0.5)
            data, addr = sock.recvfrom(BUFFER_SIZE)
        except socket.timeout:
            continue
        except OSError:
            break
        _ingest_packet(data, addr)

def parse_payload(data: bytes) -> dict | None:
    """Decode and validate one telemetry datagram, or return None to drop it."""
    try:
        payload = json.loads(data.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None

    hostname = payload.get("hostname", "unknown")
    if not isinstance(hostname, str):
        return None
    hostname = hostname or "unknown"

    seq = payload.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool):
        return None

    normalized = {"hostname": hostname, "seq": seq}
    for key in ("timestamp", "temp", "humidity", "wind_speed"):
        value = payload.get(key)
        if (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or not math.isfinite(value)
        ):
            return None
        normalized[key] = float(value)
    return normalized

def _ingest_packet(data: bytes, addr: tuple) -> bool:
    """Validate and append one datagram to the active bucket."""
    payload = parse_payload(data)
    if payload is None:
        return False

    client_id = resolve_client_id(payload["hostname"], addr)
    with bucket_lock:
        if client_id not in active_bucket:
            active_bucket[client_id] = []
        active_bucket[client_id].append(payload)
    return True

class DTLSSession:
    """One peer's DTLS state on the shared UDP listener."""

    def __init__(self, server_ctx, addr: tuple) -> None:
        self.server_ctx = server_ctx
        self.addr = addr
        self.buffer = None
        self.established = False

    def _new_buffer(self) -> None:
        self.buffer = self.server_ctx.wrap_buffers()
        self.buffer.setcookieparam(self.addr[0].encode("ascii"))

    def _flush(self, sock: socket.socket) -> None:
        while True:
            chunk = self.buffer.peek_outgoing(BUFFER_SIZE)
            if not chunk:
                break
            sock.sendto(chunk, self.addr)
            self.buffer.consume_outgoing(len(chunk))

    def _read_application_data(self) -> None:
        try:
            while True:
                data = self.buffer.read(BUFFER_SIZE)
                if not data:
                    break
                _ingest_packet(data, self.addr)
        except WantReadError:
            pass

    def _drive_handshake(self, sock: socket.socket) -> None:
        while self.buffer._handshake_state is not HandshakeStep.HANDSHAKE_OVER:
            try:
                self.buffer.do_handshake()
            except HelloVerifyRequest:
                # Verify cookie was written; next ClientHello retry needs a fresh buffer.
                self._flush(sock)
                self.buffer = None
                return
            except WantWriteError:
                self._flush(sock)
            except WantReadError:
                self._flush(sock)
                return
            except Exception:
                self._flush(sock)
                raise
        self._flush(sock)
        self.established = True

    def handle(self, sock: socket.socket, data: bytes) -> None:
        if self.established:
            self.buffer.receive_from_network(data)
            self._read_application_data()
            return

        if self.buffer is None:
            self._new_buffer()
        self.buffer.receive_from_network(data)
        self._drive_handshake(sock)
        if self.established:
            self._read_application_data()

def dtls_catcher_loop(sock: socket.socket, server_ctx) -> None:
    """Demultiplex DTLS datagrams by peer on one bound UDP socket."""
    sessions: dict[tuple, DTLSSession] = {}
    sock.settimeout(0.5)
    while not shutdown_requested.is_set():
        try:
            data, addr = sock.recvfrom(BUFFER_SIZE)
        except socket.timeout:
            continue
        except OSError:
            break

        session = sessions.get(addr)
        if session is None:
            session = DTLSSession(server_ctx, addr)
            sessions[addr] = session

        was_established = session.established
        try:
            session.handle(sock, data)
        except Exception as exc:
            label = "DTLS error" if was_established else "DTLS handshake error"
            print(f"\033[1;33m[SERVER] {label} from {addr}: {exc}\033[0m", flush=True)
            sessions.pop(addr, None)
            continue

        if session.established and not was_established:
            print(f"\033[1;36m[SERVER] DTLS session established with {addr}\033[0m", flush=True)

def compute_stats(values: list[float]) -> tuple[float, float, float]:
    """Return (mean, min, max) for a non-empty list of floats."""
    return (sum(values) / len(values), min(values), max(values))

def aggregate_window(bucket: dict[str, list[dict]], window_end: float) -> list[dict]:
    """Compute per-client summary statistics for one tumbling window.

    For each client that sent at least one packet during the window the function
    produces a row containing:
      - Weather metric statistics (avg / min / max for temp, humidity, wind)
      - End-to-end latency: window_end − packet_timestamp, averaged across the
        window.  This approximates how stale the data is when it is processed.
      - Packet-loss estimation: Because UDP is a best-effort, connectionless
        protocol there is no built-in acknowledgement or retransmission.  The
        server cannot know exactly which packets were dropped; it infers loss
        from gaps in the monotonically increasing sequence numbers supplied by
        the client.  Formula: loss% = (expected − received) / expected × 100
        where expected = max_seq − min_seq + 1 within the window.
    """
    rows = []
    for client_id, packets in sorted(bucket.items()):
        # Network duplicates/retransmits must not count as extra packets received.
        unique_packets = {}
        for packet in packets:
            unique_packets.setdefault(packet["seq"], packet)
        packets = list(unique_packets.values())
        n = len(packets)
        if n == 0:
            continue

        temps      = [p["temp"] for p in packets]
        humidities = [p["humidity"] for p in packets]
        winds      = [p["wind_speed"] for p in packets]

        t_avg, t_min, t_max = compute_stats(temps)
        h_avg, h_min, h_max = compute_stats(humidities)
        w_avg, w_min, w_max = compute_stats(winds)

        # Latency = time elapsed between the client timestamping the packet and
        # the server closing the window — a proxy for end-to-end delivery delay.
        latencies_ms = [max(0.0, window_end - p["timestamp"]) * 1000.0 for p in packets]
        avg_latency_ms = sum(latencies_ms) / len(latencies_ms)

        # Sequence-number-based packet-loss estimation (UDP has no ACKs)
        seqs = [p["seq"] for p in packets]
        min_seq = min(seqs)
        max_seq = max(seqs)
        packets_expected = max_seq - min_seq + 1          # contiguous range
        packets_received = n                              # unique packets seen
        loss_pct = ((packets_expected - packets_received) / packets_expected) * 100.0 if packets_expected > 0 else 0.0
        loss_pct = max(0.0, min(100.0, loss_pct))

        row = {
            "timestamp_window_end": round(window_end, 3),
            "client_id":           client_id,
            "temp_avg":            round(t_avg, 2),
            "temp_min":            round(t_min, 2),
            "temp_max":            round(t_max, 2),
            "humidity_avg":        round(h_avg, 2),
            "humidity_min":        round(h_min, 2),
            "humidity_max":        round(h_max, 2),
            "wind_avg":            round(w_avg, 2),
            "wind_min":            round(w_min, 2),
            "wind_max":            round(w_max, 2),
            "packets_expected":    packets_expected,
            "packets_received":    packets_received,
            "loss_percentage":     round(loss_pct, 2),
            "avg_latency_ms":      round(avg_latency_ms, 2),
        }
        rows.append(row)
    return rows

CSV_COLUMNS = [
    "timestamp_window_end", "client_id",
    "temp_avg", "temp_min", "temp_max",
    "humidity_avg", "humidity_min", "humidity_max",
    "wind_avg", "wind_min", "wind_max",
    "packets_expected", "packets_received", "loss_percentage",
    "avg_latency_ms",
]

def init_csv() -> None:
    # Every server run starts with a fresh CSV containing only the header.
    with open(CSV_FILE, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()

def append_csv_rows(rows: list[dict]) -> None:
    # Append aggregated rows to CSV
    with open(CSV_FILE, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        for row in rows:
            writer.writerow(row)

def print_window_report(rows: list[dict], window_num: int, final: bool = False) -> None:
    # Print formatted window summary
    tag = "FINAL FLUSH" if final else f"WINDOW #{window_num}"
    border  = "═" * 72
    divider = "─" * 72

    print(f"\n\033[1;36m╔{border}╗\033[0m")
    print(f"\033[1;36m║\033[0m  \033[1;33m⏱  {tag}  —  {time.strftime('%Y-%m-%d %H:%M:%S')}  {len(rows)} client(s)\033[0m")
    print(f"\033[1;36m╚{border}╝\033[0m")

    if not rows:
        print("   (no data received in this window)")
        return

    for row in rows:
        print(f"\n  \033[1;32m{row['client_id']}\033[0m")
        print(f"  {divider}")
        print(f"    Temp (°C)       │  avg {row['temp_avg']:>7.2f}  │  min {row['temp_min']:>7.2f}  │  max {row['temp_max']:>7.2f}")
        print(f"    Humidity (%)    │  avg {row['humidity_avg']:>7.2f}  │  min {row['humidity_min']:>7.2f}  │  max {row['humidity_max']:>7.2f}")
        print(f"    Wind (km/h)     │  avg {row['wind_avg']:>7.2f}  │  min {row['wind_min']:>7.2f}  │  max {row['wind_max']:>7.2f}")
        print(f"    Packets         │  rcvd {row['packets_received']:>5d}   │  expd {row['packets_expected']:>5d}   │  loss {row['loss_percentage']:>6.2f}%")
        print(f"    Avg Latency     │  {row['avg_latency_ms']:.2f} ms")

def aggregator_loop() -> None:
    """Tumbling-window aggregator (runs in the Aggregator daemon thread).

    A *tumbling window* is a fixed-size, non-overlapping time interval.  Every
    WINDOW_SECONDS seconds the thread:
      1. Atomically swaps the active bucket with an empty one (under the lock)
         so the catcher thread can continue writing without blocking.
      2. Computes per-client statistics on the snapshot.
      3. Appends the results to telemetry.csv for offline analysis.
      4. Prints a formatted report to stdout.

    On shutdown (SIGINT), the loop performs one final flush of whatever partial
    window data remains before exiting.
    """
    init_csv()
    window_num = 0

    while not shutdown_requested.is_set():
        # Block for WINDOW_SECONDS, but wake early if shutdown is signalled
        shutdown_requested.wait(timeout=WINDOW_SECONDS)

        window_num += 1
        window_end = time.time()
        is_final = shutdown_requested.is_set()

        # Atomic snapshot: grab the bucket and immediately clear it so the
        # catcher thread is not blocked while we compute statistics.
        with bucket_lock:
            snapshot = copy.deepcopy(active_bucket)
            active_bucket.clear()

        rows = aggregate_window(snapshot, window_end)
        if rows:
            append_csv_rows(rows)
        print_window_report(rows, window_num, final=is_final)

        if is_final:
            break

def handle_shutdown_signal(signum, frame):
    name = signal.Signals(signum).name
    print(f"\n\033[1;31m[SERVER] {name} received — shutting down…\033[0m")
    shutdown_requested.set()

def _bind_udp_socket(bind_ip: str, bind_port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    except OSError:
        pass
    try:
        sock.bind((bind_ip, bind_port))
    except OSError as exc:
        sock.close()
        print(
            f"\033[1;31m[SERVER] ERROR: cannot bind to {bind_ip}:{bind_port}: {exc}\033[0m",
            file=sys.stderr,
        )
        sys.exit(1)
    return sock

def build_dtls_server_socket(psk_id: str, psk_key: str, bind_ip: str, bind_port: int):
    # Build DTLS context and bind a plain UDP listener (demultiplexed per peer).
    if ServerContext is None:
        print("\033[1;31m[SERVER] ERROR: python-mbedtls is not installed.\033[0m")
        print("\033[1;33m[SERVER] Install it with: pip install python-mbedtls\033[0m")
        sys.exit(1)

    psk_store = {psk_id: psk_key.encode("utf-8")}
    dtls_conf = DTLSConfiguration(
        pre_shared_key_store=psk_store,
        validate_certificates=False,
    )
    srv_ctx = ServerContext(dtls_conf)
    srv_sock = _bind_udp_socket(bind_ip, bind_port)
    return srv_ctx, srv_sock

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Telemetry Aggregation Server")
    parser.add_argument("--dtls", action="store_true", default=False, help="Enable DTLS")
    parser.add_argument("--psk-id", default=DEFAULT_PSK_ID, metavar="IDENTITY", help="PSK ID")
    parser.add_argument("--psk-key", type=psk_key, default=DEFAULT_PSK_KEY, metavar="SECRET", help="PSK key")
    parser.add_argument("--port", type=port_number, default=BIND_PORT, metavar="PORT", help="UDP port")
    return parser.parse_args()

def main() -> None:
    args = parse_args()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, handle_shutdown_signal)

    if args.dtls:
        # DTLS mode setup
        srv_ctx, srv_sock = build_dtls_server_socket(
            psk_id=args.psk_id,
            psk_key=args.psk_key,
            bind_ip=BIND_IP,
            bind_port=args.port,
        )
        print(f"\033[1;32m[SERVER] Listening on {BIND_IP}:{args.port} (DTLS)\033[0m", flush=True)
        catcher = threading.Thread(
            target=dtls_catcher_loop,
            args=(srv_sock, srv_ctx),
            name="DTLS-Catcher",
            daemon=True,
        )
    else:
        # Plain UDP mode setup
        sock = _bind_udp_socket(BIND_IP, args.port)
        print(f"\033[1;32m[SERVER] Listening on {BIND_IP}:{args.port} (UDP)\033[0m", flush=True)
        catcher = threading.Thread(target=catcher_loop, args=(sock,), name="Catcher", daemon=True)

    aggregator = threading.Thread(target=aggregator_loop, name="Aggregator", daemon=False)
    catcher.start()
    aggregator.start()
    aggregator.join()

    if args.dtls:
        srv_sock.close()
    else:
        sock.close()

    print(f"\033[1;32m[SERVER] Shutdown complete.\033[0m")

if __name__ == "__main__":
    main()
