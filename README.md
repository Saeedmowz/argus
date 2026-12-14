# Argus

**A Python network intrusion detection system for learning, lab validation and traffic visibility.**

Argus observes packet metadata, evaluates it against lightweight detection rules, and streams findings to a terminal or browser dashboard. A deterministic-free synthetic traffic mode makes the complete workflow easy to demonstrate without privileged packet capture.

<p align="center">
  <img src="screenshots/dashboard-demo-alerts.png" alt="Argus dashboard showing simulated network security alerts" width="900">
</p>

<p align="center">
  <strong>Python 3.9+</strong> · <strong>Flask</strong> · <strong>Scapy (optional)</strong> · <strong>pytest</strong>
</p>

## What it detects

| Detection | Signal | Default threshold |
|---|---|---|
| Port scan | One source sends TCP SYN packets to many distinct ports on one destination | 15 ports / 5 seconds |
| Host sweep | One source sends TCP SYN packets to many distinct hosts on the same destination port | 10 hosts / 5 seconds |\n| SYN burst | A destination receives an unusually high volume of TCP SYN packets | 40 SYNs / 3 seconds |
| ARP mapping change | A previously observed IP-to-MAC mapping changes before its baseline expires | First changed mapping |

These are **heuristic indicators**, not proof of compromise. For example, legitimate network changes can trigger an ARP mapping alert, and the SYN detector measures SYN volume rather than validating completed TCP handshakes. Correlate alerts with other telemetry before taking action. Detector state is bounded: port-scan and host-sweep tracking each retain at most 10,000 flows, SYN tracking at most 4,096 targets, and ARP tracking at most 8,192 IP bindings. ARP baselines expire after one hour by default.

## Highlights

- Shared event model for live packet capture and synthetic traffic.
- Small detector interface that makes additional rules straightforward to add.
- Bounded alert history, per-source cooldowns and JSON export support.
- Thread-safe alert notifications; failing dashboard listeners do not stop packet processing.
- Flask dashboard with alert history, severity statistics and Server-Sent Events.
- Bounded per-client stream queues so a slow browser cannot stall packet capture.
- Safe DOM rendering for packet-derived alert text.
- Configurable detector thresholds, time windows, ARP baseline lifetime and state budgets through the Python API.
- Automated tests that run without raw-socket privileges or a live network.

## Screenshots

| Dashboard | Terminal |
|---|---|
| ![Dashboard in live mode](screenshots/dashboard-live-mode.png) | ![CLI demo mode](screenshots/cli-demo-mode.png) |
| ![Dashboard alert feed](screenshots/dashboard-demo-alerts.png) | ![CLI live mode](screenshots/cli-live-mode.png) |

## Requirements

- Python 3.9 or newer
- Git
- Scapy and operating-system packet-capture support only for live mode
- Administrator/root privileges may be required for live packet capture
- Windows live capture requires [Npcap](https://npcap.com)

## Install

```bash
git clone https://github.com/Saeedmowz/argus.git
cd argus
python -m venv .venv
```

Activate the environment:

**macOS / Linux**
```bash
source .venv/bin/activate
```

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```

Install the project and test tools:

```bash
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

For live packet capture, install the optional extra:

```bash
python -m pip install -e ".[live]"
```

## Run Argus

### Browser dashboard (recommended)

```bash
python -m argus.cli dashboard
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). Demo mode is the default and requires no elevated privileges.

Speed up the synthetic traffic:

```bash
python -m argus.cli dashboard --speed 3
```

### Terminal mode

```bash
python -m argus.cli run
```

### Live capture

Choose an interface available on your machine:

```bash
python -m argus.cli run --live --iface en0
python -m argus.cli dashboard --live --iface en0
```

The interface name above is an example; use your actual network interface. Live capture requires Scapy and appropriate OS permissions.

### CLI options

```text
argus run [--live] [--iface IFACE] [--speed SPEED]
argus dashboard [--live] [--iface IFACE] [--speed SPEED] [--host HOST] [--port PORT]
```

The dashboard binds to `127.0.0.1` by default. Binding to a non-loopback address exposes the dashboard on that network. The dashboard does not provide user authentication or TLS; do not expose it directly to an untrusted network. Use a properly secured reverse proxy and access controls if you need remote access.

## Tune detection thresholds

The detector classes accept explicit thresholds and memory budgets. You can pass those settings into the engine without changing detector code:

```python
from argus.alerts import AlertManager
from argus.engine import DetectionEngine

engine = DetectionEngine(
    AlertManager(),
    detector_options={
        "port_scan": {"port_threshold": 20, "window_seconds": 8, "max_tracked_flows": 5000},\n        "host_scan": {"host_threshold": 12, "window_seconds": 6, "max_tracked_flows": 5000},
        "syn_flood": {"syn_threshold": 60, "window_seconds": 4, "max_tracked_targets": 2048},
        "arp_spoof": {"binding_ttl_seconds": 1800, "max_bindings": 4096},
    },
)
```

Use lower thresholds for sensitive lab demonstrations and tune upward only after observing normal traffic. Larger windows can increase false positives; memory limits intentionally evict the least-recently-used tracked flow or target when capacity is reached.

## API

| Endpoint | Purpose |
|---|---|
| `GET /` | Browser dashboard |
| `GET /health` | Traffic worker health |
| `GET /api/alerts` | Most recent 100 alerts |
| `GET /api/stats` | Alert counts and processed packet count |
| `GET /api/stream` | Server-Sent Events alert stream |

## Tests

Run the full test suite:

```bash
python -m pytest -v
```

Tests use synthetic packet events and Flask's test client. They do not require Scapy, root access, Npcap or a live network.

## Architecture

```text
Scapy capture ─┐
               ├─> PacketEvent ─> DetectionEngine ─> Detectors
Simulator ─────┘                                  │
                                                  v
                                             AlertManager
                                              /        \
                                         Terminal    Flask API
                                                        │
                                                   SSE stream
                                                        │
                                                     Browser
```

```text
argus/
├── argus/
│   ├── cli.py
│   ├── models.py
│   ├── engine.py
│   ├── alerts.py
│   ├── simulator.py
│   ├── sniffer.py
│   ├── detectors/
│   └── dashboard/
├── tests/
├── screenshots/
├── .github/workflows/
├── setup.py
└── pyproject.toml
```

## Responsible use

Use live capture only on networks and devices you own or are explicitly authorized to monitor. Argus is an educational and defensive monitoring project; it is not a replacement for a professionally maintained IDS/IPS, endpoint protection, or a security operations process.

## Contributing

Bug reports, focused detector improvements and tests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please do not publish sensitive packet captures, credentials or exploitable details in public issues. See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
