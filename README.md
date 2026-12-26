# 📡 Distributed Weather Telemetry System

A real-time, multi-client weather telemetry system built from the ground up using
**raw socket programming** in Python. The project demonstrates core computer
networking concepts including the UDP transport protocol, the DTLS security layer,
concurrent network I/O with threads, and time-windowed stream aggregation.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Architecture](#architecture)
- [Networking Concepts Demonstrated](#networking-concepts-demonstrated)
  - [UDP — User Datagram Protocol](#udp--user-datagram-protocol)
  - [DTLS — Datagram Transport Layer Security](#dtls--datagram-transport-layer-security)
  - [DTLS Cookie Exchange (RFC 6347 §4.2.1)](#dtls-cookie-exchange-rfc-6347-4211)
  - [Pre-Shared Key (PSK) Authentication](#pre-shared-key-psk-authentication)
  - [Packet-Loss Estimation via Sequence Numbers](#packet-loss-estimation-via-sequence-numbers)
  - [End-to-End Latency Measurement](#end-to-end-latency-measurement)
  - [Tumbling Windows](#tumbling-windows)
- [File Structure](#file-structure)
- [Setup & Requirements](#setup--requirements)
- [Usage](#usage)
  - [Mode 1 — Plain UDP](#mode-1--plain-udp)
  - [Mode 2 — DTLS (Encrypted)](#mode-2--dtls-encrypted)
  - [Load Testing with test.py](#load-testing-with-testpy)
  - [Running Tests](#running-tests)
- [CSV Output Format](#csv-output-format)
- [Design Decisions & Challenges](#design-decisions--challenges)

---

## Project Overview

The system simulates a network of IoT weather stations (clients) streaming sensor
readings to a central aggregation server. Each client:

- Generates **realistic sensor data** using a *random walk* — values drift
  gradually over time rather than jumping randomly, mimicking real physical sensors.
- Sends readings every **100 ms** as compact JSON datagrams over the network.
- Identifies itself by hostname and tags each packet with a monotonic **sequence
  number** and a Unix **timestamp**.

The server:

- Receives packets from **N simultaneous clients** concurrently.
- Aggregates readings into **5-second tumbling windows**.
- Computes `avg / min / max` statistics for temperature, humidity, and wind speed.
- Estimates **packet-loss percentage** and **average end-to-end latency** per
  window per client.
- Starts each run with a fresh `telemetry.csv`, appends per-window statistics to
  it, and prints a live report to the console.

The same codebase supports two transport modes, switchable with a single flag:

| Mode | Socket type | Encryption | Use case |
|------|-------------|------------|----------|
| UDP (default) | `SOCK_DGRAM` | None | Development / LAN testing |
| DTLS (`--dtls`) | `SOCK_DGRAM` + mbedTLS wrap | TLS 1.2 PSK | Secure / production scenario |

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                           server.py                                  │
│                                                                      │
│   ┌──────────────────────┐         ┌───────────────────────────────┐ │
│   │   Catcher Thread     │         │      Aggregator Thread        │ │
│   │  (daemon, UDP/DTLS)  │         │  (non-daemon, runs on main)   │ │
│   │                      │         │                               │ │
│   │  recvfrom() loop     │  ──────►│  Every WINDOW_SECONDS (5 s):  │ │
│   │  ↓ validate JSON     │  shared │  1. Snapshot + clear bucket   │ │
│   │  ↓ resolve client ID │  bucket │  2. Compute stats per client  │ │
│   │  ↓ append to bucket  │ (locked)│  3. Append to telemetry.csv   │ │
│   └──────────────────────┘         │  4. Print console report      │ │
│                                    └───────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────┘
             ▲  UDP datagrams (plain or DTLS-encrypted)
             │
   ┌─────────┴──────────┐
   │     client.py      │  (one process per station; N can run in parallel)
   │                    │
   │  Random-walk sim   │
   │  ↓ build payload   │
   │  ↓ JSON-encode     │
   │  ↓ sendto / send   │
   │  sleep(0.1 s)      │
   └────────────────────┘
```

The server uses **two threads** to separate concerns:

- **Catcher thread** — a tight `recvfrom()` loop focused purely on receiving
  packets and appending them to the shared in-memory bucket as fast as possible.
- **Aggregator thread** — wakes up every 5 seconds, atomically swaps the bucket,
  and does all the heavy lifting (stats, CSV, printing) without blocking the
  catcher.

A `threading.Lock` guards the shared bucket. The aggregator does a
`copy.deepcopy` then immediately releases the lock so the catcher thread is
blocked for the shortest possible time.

---

## Networking Concepts Demonstrated

### UDP — User Datagram Protocol

UDP operates at the Transport Layer (Layer 4) of the OSI model. Unlike TCP, it
is **connectionless** — there is no handshake, no acknowledgement, no
retransmission. A sender just fires datagrams at a destination IP:port and moves
on.

**Why UDP for telemetry?**

- **Low overhead**: No connection state, no per-packet ACKs. Each 10 Hz reading
  fits in a single small datagram.
- **Latency-tolerant**: A slightly stale packet is usually better than a delayed
  one. Telemetry systems prefer freshness over guaranteed delivery.
- **Scalability**: The server handles all N clients on a single socket
  (`recvfrom` returns the sender's address with each datagram).

**Trade-off**: Packets can be silently dropped by the OS buffer or network. This
project explicitly measures and reports that loss.

---

### DTLS — Datagram Transport Layer Security

[RFC 6347](https://datatracker.ietf.org/doc/html/rfc6347) defines **DTLS**, the
datagram equivalent of TLS. It provides the same security guarantees as TLS
(confidentiality, integrity, authentication) but is adapted for unreliable,
unordered datagram transports.

Key adaptations DTLS makes over TLS:

| TLS assumption | DTLS solution |
|---|---|
| Bytes arrive in order | Added sequence numbers inside the record layer |
| No packet loss | Handshake messages are retransmitted on timeout |
| No spoofed source IPs | Cookie exchange proves the client's address |

In this project, DTLS is implemented via the `python-mbedtls` library (a Python
binding over the widely-used [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) C
library).

---

### DTLS Cookie Exchange (RFC 6347 §4.2.1)

The cookie exchange is the most important DTLS-specific mechanism implemented in
this project. It defends the server against two attacks:

1. **IP spoofing**: An attacker forges the source IP of a `ClientHello`, wasting
   server resources on handshakes that can never complete.
2. **Amplification DoS**: A tiny `ClientHello` triggers a large
   `ServerHello` / certificate chain, which the server sends to a spoofed victim.

**How the cookie exchange works:**

```
Client                                 Server
  │                                      │
  │── ClientHello ───────────────────────►│
  │                                      │ (no state allocated yet)
  │◄── HelloVerifyRequest + Cookie ──────│
  │                                      │
  │── ClientHello + Cookie ─────────────►│
  │                                      │ (cookie verified → state allocated)
  │◄── ServerHello ──────────────────────│
  │         ... normal TLS handshake ... │
```

The server derives the cookie from the client's IP address using `setcookieparam`.
If a legitimate client re-sends the `ClientHello` with the cookie, the server
verifies it and continues. If a spoofed IP is used, the attacker never sees the
`HelloVerifyRequest` so cannot echo the cookie back.

The server keeps a single bound UDP socket and demultiplexes datagrams by peer
address into per-peer mbedTLS buffers. On first contact, `do_handshake()` raises
`HelloVerifyRequest`; the server flushes the cookie response and waits for the
retried `ClientHello` in a fresh buffer for that peer. This avoids closing or
rebinding the shared listener while other clients are connecting.

---

### Pre-Shared Key (PSK) Authentication

Standard TLS uses X.509 certificates for authentication, which require a PKI
(Certificate Authority, certificate signing, etc.). For IoT and embedded
scenarios this is often impractical.

**PSK mode** replaces the certificate exchange with a simple shared secret
(`psk_id` + `psk_key`). Both the client and server must be pre-configured with
the same key pair. This is practical for closed, controlled deployments.

```
DEFAULT_PSK_ID  = "weather_station"
DEFAULT_PSK_KEY = "telemetry_secret_key_2024"
```

Custom keys can be passed via `--psk-id` and `--psk-key` flags on both the
server and client.

---

### Packet-Loss Estimation via Sequence Numbers

Because UDP provides no delivery confirmation, the server cannot directly observe
dropped packets. Instead, it infers loss from **monotonically increasing sequence
numbers** that each client embeds in every payload.

Within each 5-second window:

```
packets_expected = max(seq) − min(seq) + 1   # contiguous range the client covered
packets_received = count of datagrams seen    # actual arrivals
loss%            = (expected − received) / expected × 100
```

This method correctly identifies gaps in the sequence space regardless of the
window boundaries — even if the window captures only the middle of a sequence.
Note that it slightly over-estimates loss at window boundaries if the first or
last packet of the window was dropped.

---

### End-to-End Latency Measurement

Each payload includes a Unix-epoch timestamp set by the client at send time. The
server records the current time when it closes the window (`window_end`). The
difference is a proxy for end-to-end delivery latency:

```
latency_ms = (window_end − packet.timestamp) × 1000
```

This is averaged across all packets in the window, giving an indication of how
stale the data is by the time it is processed. On a loopback interface this is
dominated by the 5-second window delay itself, yielding latencies in the
2000–3000 ms range as seen in the sample CSV.

---

### Tumbling Windows

A **tumbling window** is a fixed-duration, non-overlapping time bucket. This
project uses a 5-second tumbling window for stream aggregation:

```
|<─── 5 s ───>|<─── 5 s ───>|<─── 5 s ───>|
  Window #1      Window #2      Window #3 ...
```

Each window is independent — packets are collected, statistics are computed, the
bucket is cleared, and the cycle repeats. This is a foundational pattern in
stream processing systems (Apache Kafka Streams, Apache Flink, etc.).

---

## File Structure

```
Distributed-Weather-Telemetry-System/
├── server.py        # Aggregation server (UDP + DTLS dual mode)
├── client.py        # Simulated weather station client
├── test.py          # Load-test harness — spawns server + N clients
├── cli_utils.py     # Shared CLI validation helpers
├── requirements.txt # DTLS dependency (python-mbedtls)
├── tests/           # Unit and integration tests
├── README.md
└── .gitignore       # Ignores virtual environments and telemetry.csv
```

`telemetry.csv` is generated fresh at every server start and is not committed.

---

## Setup & Requirements

### Python version

Python **3.10+** is required. DTLS has been tested with Python 3.12 and
`python-mbedtls==2.10.1`; Python 3.12 is recommended for DTLS mode.

### System prerequisites (only needed if building DTLS from source)

`python-mbedtls` normally installs from a prebuilt wheel that bundles Mbed TLS.
If pip has to build it from source, install a C compiler and the Mbed TLS headers:

```bash
# Fedora / RHEL / CentOS
sudo dnf install gcc mbedtls-devel

# Debian / Ubuntu
sudo apt install gcc libmbedtls-dev
```

### Virtual environment (required for DTLS mode)

```bash
# From the project root:
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

# Verify the library is available:
python -c "import mbedtls; print('mbedtls OK')"
```

If `python3.12` is not available, use a Python 3.10+ interpreter that has a
`python-mbedtls` wheel available. To deactivate when done:

```bash
deactivate
```

> **Note:** Plain-UDP mode works with the standard library and does **not**
> require the virtual environment. Only `--dtls` mode needs `python-mbedtls`.

### Dependencies (inside `.venv`)

| Package | Version | Purpose |
|---|---|---|
| `python-mbedtls` | 2.10.1 | DTLS / TLS via Mbed TLS C bindings |
| `certifi` | installed transitively | CA bundle (dependency of mbedtls) |

---

## Usage

All commands below assume you are in the project root directory:

```bash
cd Distributed-Weather-Telemetry-System
```

---

### Mode 1 — Plain UDP

**Step 1:** Start the server (listens on `0.0.0.0:5005` by default):

```bash
python server.py
```

**Step 2:** In a separate terminal, start one or more clients:

```bash
python client.py
```

Multiple clients can be started simultaneously in separate terminals:

```bash
# Terminal 2
python client.py

# Terminal 3
python client.py
```

**Optional flags:**

```
server.py:
  --port PORT       UDP port to bind (default: 5005)

client.py:
  --server HOST     Server IP address (default: 127.0.0.1)
  --port PORT       Server port (default: 5005)
```

**Stop the server** with `Ctrl+C`. It will perform a final flush of any
in-progress window before exiting gracefully.

---

### Mode 2 — DTLS (Encrypted)

> **Requires the `.venv` virtual environment to be active.**

```bash
source .venv/bin/activate
```

**Step 1:** Start the server in DTLS mode:

```bash
python server.py --dtls
```

With custom PSK credentials:

```bash
python server.py --dtls --psk-id my_station --psk-key my_secret_key
```

**Step 2:** Start a client in DTLS mode (credentials must match the server):

```bash
python client.py --dtls
```

With custom credentials:

```bash
python client.py --dtls --psk-id my_station --psk-key my_secret_key
```

**Optional flags (same on both sides):**

```
  --dtls                Enable DTLS transport
  --psk-id IDENTITY     PSK identity string (default: weather_station)
  --psk-key SECRET      PSK secret key (default: telemetry_secret_key_2024)
  --port PORT           Port number
```

---

### Load Testing with test.py

`test.py` is an automated harness that spawns the server and N clients in a
single command, making it easy to stress-test the aggregation pipeline.

**Usage:**

```bash
python test.py <num_clients> [options]
```

**Plain UDP — 5 simultaneous clients:**

```bash
python test.py 5
```

**DTLS — 3 simultaneous clients:**

```bash
source .venv/bin/activate
python test.py 3 --dtls
```

**Full options:**

```
positional arguments:
  num_clients           Number of client processes to launch

optional arguments:
  --dtls                Enable DTLS on server and all clients
  --psk-id IDENTITY     PSK identity (default: weather_station)
  --psk-key SECRET      PSK secret (default: telemetry_secret_key_2024)
  --server HOST         Server IP (default: 127.0.0.1)
  --port PORT           Port (default: 5005)
```

The server output appears on the console; client stdout/stderr is suppressed.
Press `Ctrl+C` to stop clients and let the server flush its final window before
exiting cleanly.

> **Expected throughput**: At 10 packets/s per client, `N` clients produce
> `N × 10` packets/s. The test script prints this expected rate on startup.

---

### Running Tests

The test suite uses only the standard library:

```bash
# Core tests plus CLI/lifecycle tests (plain UDP)
python -m unittest discover -s tests -v

# Full suite including concurrent DTLS clients
source .venv/bin/activate
python -m unittest discover -s tests -v
```

---

## CSV Output Format

Every server run starts with a fresh `telemetry.csv` containing the header;
per-window statistics are then appended during the run. `telemetry.csv` is
gitignored and is never committed. Each row represents one client's statistics
for one 5-second window.

| Column | Type | Description |
|---|---|---|
| `timestamp_window_end` | float (Unix epoch) | When the window closed |
| `client_id` | string | Hostname (with suffix if multiple clients per host) |
| `temp_avg` | float (°C) | Mean temperature in window |
| `temp_min` | float (°C) | Minimum temperature in window |
| `temp_max` | float (°C) | Maximum temperature in window |
| `humidity_avg` | float (%) | Mean relative humidity |
| `humidity_min` | float (%) | Minimum humidity |
| `humidity_max` | float (%) | Maximum humidity |
| `wind_avg` | float (km/h) | Mean wind speed |
| `wind_min` | float (km/h) | Minimum wind speed |
| `wind_max` | float (km/h) | Maximum wind speed |
| `packets_expected` | int | `max_seq − min_seq + 1` (inferred from gaps) |
| `packets_received` | int | Actual datagrams received in window |
| `loss_percentage` | float (%) | Estimated UDP packet loss |
| `avg_latency_ms` | float (ms) | Mean window-end − send-timestamp latency |

**Example rows** (illustrative):

```
timestamp_window_end,client_id,temp_avg,...,packets_received,loss_percentage,avg_latency_ms
1776417459.099,fedora,17.41,...,35,0.0,1787.02
1776417459.099,fedora-1,17.07,...,35,0.0,1727.95
1776417459.099,fedora-2,24.48,...,34,0.0,1731.64
```

Three clients (`fedora`, `fedora-1`, `fedora-2`) ran on the same machine. All
35–34 packets were received with 0% loss over loopback.

---

## Design Decisions & Challenges

### 1. Thread safety without a queue

An alternative design would use a `queue.Queue` between the catcher and
aggregator. This project instead uses a single shared dict + `threading.Lock`.
The lock is held for the minimum time possible: the aggregator does a
`deepcopy` under the lock and immediately clears the bucket, then releases it.
This keeps catcher blocking time negligible even at high packet rates.

### 2. DTLS per-peer sessions on one listener

Unlike plain UDP (where one socket serves all clients), DTLS needs independent
encryption state per peer. The server keeps one bound UDP listener and
demultiplexes incoming datagrams by peer address into per-peer mbedTLS buffers.
This avoids closing/rebinding the listener during the cookie exchange and lets
many DTLS clients complete their handshakes concurrently.

### 3. Graceful shutdown with `threading.Event`

`shutdown_requested` is a `threading.Event` rather than a plain boolean. The
aggregator uses `shutdown_requested.wait(timeout=WINDOW_SECONDS)` instead of
`time.sleep()`. The server handles both `SIGINT` (`Ctrl+C`) and `SIGTERM`; the
wait wakes immediately rather than waiting up to 5 seconds, ensuring the final
window flush happens promptly. `test.py` stops clients first, then signals the
server and waits for this flush before exiting.

### 4. Client hostname disambiguation

When `N` clients run on the same machine, they all report the same hostname.
The `resolve_client_id` function maintains a registry that appends a numeric
suffix (`fedora`, `fedora-1`, `fedora-2`, ...) to distinguish them while keeping
the name human-readable in the CSV and console output.

### 5. No external dependencies for plain UDP

Plain UDP mode uses only the Python standard library (`socket`, `threading`,
`json`, `csv`). The `python-mbedtls` dependency is optional and is only
required for `--dtls`, keeping the base usage dependency-free.

### 6. Input validation and robust aggregation

Incoming datagrams are validated before entering the shared bucket: malformed
JSON, non-object payloads, missing fields, wrong types, and non-finite numbers
are dropped. Sequence-number duplicates are deduplicated before computing
statistics and packet loss, and future client timestamps are clamped so latency
cannot go negative.
