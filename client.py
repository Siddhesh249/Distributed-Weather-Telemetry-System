#!/usr/bin/env python3
"""
client.py — Simulated Weather Station Client

Simulates a remote weather-monitoring station that continuously measures
temperature, humidity, and wind speed, then streams the readings as JSON
datagrams to the aggregation server (server.py) over plain UDP or DTLS.

Sensor simulation
-----------------
Real sensor readings do not jump randomly — they drift gradually over time.
This client models that behaviour with a *random walk*: each new reading is the
previous value plus a small random delta clamped within realistic physical
bounds.  This produces realistic-looking time-series data without any external
hardware.

Payload format (JSON, UTF-8 encoded)
-------------------------------------
  {
    "hostname":   "<machine name>",  # identifies the station
    "seq":        <int>,             # monotonic counter for loss detection
    "timestamp":  <float>,           # Unix epoch seconds (for latency calc)
    "temp":       <float>,           # °C  in [-20, 50]
    "humidity":   <float>,           # %   in [0, 100]
    "wind_speed": <float>            # km/h in [0, 150]
  }

Transport modes
---------------
- **Plain UDP**  (default): fire-and-forget datagrams, no delivery guarantee.
- **DTLS** (--dtls flag):   datagrams encrypted with TLS 1.2 using a
  Pre-Shared Key (PSK); provides confidentiality + integrity with very low
  handshake overhead compared to full certificate-based TLS.
"""

import argparse
import json
import random
import socket
import sys
import time

from cli_utils import port_number, psk_key

# Server context config
DEFAULT_SERVER_IP   = "127.0.0.1"
DEFAULT_SERVER_PORT = 5005
SEND_INTERVAL       = 0.1

# DTLS PSK config
DEFAULT_PSK_ID  = "weather_station"
DEFAULT_PSK_KEY = "telemetry_secret_key_2024"

# Sensor random walk parameters
TEMP_STEP       = 0.2
TEMP_MIN        = -20.0
TEMP_MAX        = 50.0

HUMIDITY_STEP   = 1.0
HUMIDITY_MIN    = 0.0
HUMIDITY_MAX    = 100.0

WIND_STEP       = 3.0
WIND_MIN        = 0.0
WIND_MAX        = 150.0

def clamp(value: float, lo: float, hi: float) -> float:
    """Restrict value to range [lo, hi]."""
    return max(lo, min(hi, value))

def random_walk(current: float, step: float, lo: float, hi: float) -> float:
    """Advance a random walk by a uniformly distributed delta in [-step, +step].

    The result is clamped to [lo, hi] so the simulation stays within physically
    plausible bounds (e.g., temperature never drops below -20 °C).
    """
    delta = random.uniform(-step, step)
    return clamp(current + delta, lo, hi)

def _load_mbedtls():
    try:
        from mbedtls.tls import ClientContext, DTLSConfiguration
        from mbedtls.exceptions import TLSError
    except ImportError:
        print("\033[1;31m[CLIENT] ERROR: python-mbedtls is not installed.\033[0m")
        print("\033[1;33m[CLIENT] Install it with: pip install python-mbedtls\033[0m")
        sys.exit(1)
    return ClientContext, DTLSConfiguration, TLSError

def build_dtls_socket(server_ip: str, server_port: int, psk_id: str, psk_key: str, mbedtls=None):
    """Create and connect a DTLS-wrapped UDP socket using a Pre-Shared Key (PSK)."""
    if mbedtls is None:
        mbedtls = _load_mbedtls()
    ClientContext, DTLSConfiguration, _ = mbedtls

    psk = (psk_id, psk_key.encode("utf-8"))
    dtls_conf = DTLSConfiguration(
        pre_shared_key=psk,
        validate_certificates=False,  # PSK mode; no certificate chain needed
    )

    cli_ctx  = ClientContext(dtls_conf)
    dtls_sock = cli_ctx.wrap_socket(
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM),
        server_hostname=server_ip,
    )
    dtls_sock.connect((server_ip, server_port))
    return dtls_sock

def connect_dtls(args: argparse.Namespace):
    """Complete the DTLS handshake, retrying transient network timeouts."""
    mbedtls = _load_mbedtls()
    TLSError = mbedtls[2]
    handshake_timeout = 1.0
    connect_timeout = 10.0
    retry_interval = 0.1
    deadline = time.monotonic() + connect_timeout
    attempt = 0
    last_error = None

    while time.monotonic() < deadline:
        attempt += 1
        sock = None
        try:
            sock = build_dtls_socket(
                server_ip=args.server,
                server_port=args.port,
                psk_id=args.psk_id,
                psk_key=args.psk_key,
                mbedtls=mbedtls,
            )
            sock.settimeout(handshake_timeout)
            sock.do_handshake()
            sock.settimeout(None)
            print(f"\033[1;35m[CLIENT] DTLS handshake complete ({attempt} attempts)\033[0m")
            return sock
        except KeyboardInterrupt:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            raise
        except TLSError as exc:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            print(f"\033[1;31m[CLIENT] DTLS handshake failed: {exc}\033[0m")
            sys.exit(1)
        except OSError as exc:
            last_error = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            time.sleep(retry_interval)
        except Exception as exc:
            last_error = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            time.sleep(retry_interval)

    print(
        f"\033[1;31m[CLIENT] ERROR: DTLS handshake timed out after "
        f"{connect_timeout:.0f}s: {last_error}\033[0m"
    )
    sys.exit(1)

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Telemetry Weather Station Client")
    parser.add_argument("--dtls", action="store_true", default=False, help="Enable DTLS")
    parser.add_argument("--psk-id", default=DEFAULT_PSK_ID, metavar="IDENTITY", help="PSK ID")
    parser.add_argument("--psk-key", type=psk_key, default=DEFAULT_PSK_KEY, metavar="SECRET", help="PSK key")
    parser.add_argument("--server", default=DEFAULT_SERVER_IP, metavar="HOST", help="Server IP")
    parser.add_argument("--port", type=port_number, default=DEFAULT_SERVER_PORT, metavar="PORT", help="Server port")
    return parser.parse_args()

def main() -> None:
    args = parse_args()

    hostname = socket.gethostname()
    target   = (args.server, args.port)
    sock = None

    try:
        # Transport setup
        if args.dtls:
            sock = connect_dtls(args)

            def send_payload(data: bytes) -> None:
                sock.send(data)
        else:
            # Plain UDP
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

            def send_payload(data: bytes) -> None:
                sock.sendto(data, target)

        # Seed initial readings with realistic mid-range values so the random walk
        # starts from a plausible state rather than 0.
        temperature = random.uniform(15.0, 25.0)
        humidity    = random.uniform(40.0, 60.0)
        wind_speed  = random.uniform(5.0, 15.0)
        sequence_number = 1  # Monotonically increasing; used by server for loss detection

        mode_label = "DTLS" if args.dtls else "UDP"
        print(f"[CLIENT] Station '{hostname}' transmitting to {args.server}:{args.port} via {mode_label}")

        # Main telemetry loop
        while True:
            temperature = random_walk(temperature, TEMP_STEP, TEMP_MIN, TEMP_MAX)
            humidity    = random_walk(humidity, HUMIDITY_STEP, HUMIDITY_MIN, HUMIDITY_MAX)
            wind_speed  = random_walk(wind_speed, WIND_STEP, WIND_MIN, WIND_MAX)

            payload = {
                "hostname":   hostname,
                "seq":        sequence_number,
                "timestamp":  time.time(),
                "temp":       round(temperature, 2),
                "humidity":   round(humidity, 2),
                "wind_speed": round(wind_speed, 2),
            }

            try:
                json_bytes = json.dumps(payload).encode("utf-8")
                send_payload(json_bytes)
            except OSError:
                pass

            sequence_number += 1
            time.sleep(SEND_INTERVAL)
    except KeyboardInterrupt:
        print("\n\033[1;36m[CLIENT] Shutting down…\033[0m")
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

if __name__ == "__main__":
    main()
