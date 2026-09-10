# Argus — Network Intrusion Detection System

Argus is a Python-based network intrusion detection system (NIDS). It inspects traffic in real time, runs it through a detection engine looking for common attack signatures, and surfaces alerts through both a terminal feed and a live web dashboard.

Built as a portfolio project to demonstrate applied networking, concurrency, and full-stack Python — packet analysis, a rule-based detection engine, a Flask backend, and a real-time browser dashboard driven by Server-Sent Events.

## Detections

| Detector | What it catches |
|---|---|
| **Port Scan** | A single source hitting an unusually high number of distinct ports on one host within a short window (classic `nmap -sS` behavior) |
| **SYN Flood** | A burst of TCP SYN packets against one destination without completed handshakes — a denial-of-service signature |
| **ARP Spoofing** | An IP address that suddenly resolves to a different MAC address — the signature of ARP cache poisoning / man-in-the-middle attacks |

## Two ways to run it

**Demo mode** (default) — a built-in traffic simulator generates realistic benign traffic interleaved with staged attacks. No special permissions needed, works on any machine, and is the easiest way to see the whole system working end to end.

**Live mode** (`--live`) — captures real traffic from a network interface using Scapy. Requires admin/root privileges, the `scapy` package, and (on Windows) [Npcap](https://npcap.com) installed.

## Screenshots

**Live web dashboard — demo mode**
![Dashboard demo mode with alerts](screenshots/dashboard-demo-alerts.png)

**Live web dashboard — live capture mode**
![Dashboard live mode](screenshots/dashboard-live-mode.png)

**Launching demo mode**
![CLI demo mode](screenshots/cli-demo-mode.png)

**Launching live capture mode**
![CLI live mode](screenshots/cli-live-mode.png)

**Test suite**
![pytest results](screenshots/pytest-results.png)

## Prerequisites

Before installing, make sure you have:

- **Python 3.9 or newer** installed on your machine (check with `python --version` or `py --version` on Windows)
- **A Python interpreter configured** for wherever you're running this — if you're using PyCharm, this means opening the project and confirming a valid interpreter/virtual environment is selected under Settings > Python Interpreter (PyCharm usually prompts you to create one automatically when you open the project). Without this set up, commands like `python -m argus.cli` will fail with errors like "module not found" or "python not found."
- **git** installed, to clone the repository

## Installation

Requires Python 3.9+.

**macOS / Linux**
```bash
git clone https://github.com/Saeedmowz/argus.git
cd argus
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Windows**
```bash
git clone https://github.com/Saeedmowz/argus.git
cd argus
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
```
> On Windows, `python` isn't always registered on PATH — use `py` instead if you get a "python not found" error.

> **Note on the virtual environment (venv):** the `python3 -m venv .venv` / `py -m venv .venv` step creates an isolated Python environment just for this project, and `source .venv/bin/activate` (or `.venv\Scripts\activate` on Windows) turns it on. You'll need to run the activate command again every time you open a new terminal window/tab — it doesn't stay on permanently. The `.venv` folder itself is machine-specific and is never included when you clone the repo (see `.gitignore`), so each person who runs this project creates their own.

Optionally install it as a CLI command:

**macOS / Linux**
```bash
pip install -e .
argus --version
```

**Windows**
```bash
py -m pip install -e .
argus --version
```

For live capture mode, also install Scapy:
```bash
pip install -e ".[live]"
```

## Usage

Commands below use `python`. **On Windows, use `py` instead of `python`** if `python` isn't recognized.

### Web dashboard (recommended — easiest way to see it working)

**macOS / Linux**
```bash
python -m argus.cli dashboard
```
**Windows**
```bash
py -m argus.cli dashboard
```

Then open **http://127.0.0.1:5000** in your browser. Alerts stream in live as the simulator runs staged attacks.

Speed up the demo traffic, or switch to live capture:
```bash
python -m argus.cli dashboard --speed 5        # faster simulated traffic
python -m argus.cli dashboard --live --iface eth0   # real capture (needs admin/root)
```

### Headless terminal mode
```bash
python -m argus.cli run
python -m argus.cli run --speed 10
python -m argus.cli run --live --iface eth0
```

## Running Tests

**macOS / Linux**
```bash
pip install pytest
pytest tests/ -v
```

**Windows**
```bash
py -m pip install pytest
py -m pytest tests/ -v
```

17 unit tests cover all three detectors, the alert manager's cooldown/dedup logic, and the detection engine — all run against synthetic packet events, so no network access or root privileges are needed to test the code.

## Project Structure

```
argus/
├── argus/
│   ├── cli.py                  # Argparse CLI — headless + dashboard modes
│   ├── models.py                # PacketEvent and Alert data models
│   ├── engine.py                 # Detection engine — routes events to detectors
│   ├── alerts.py                  # Alert manager — storage, cooldown, stats
│   ├── simulator.py                # Synthetic traffic generator for demo mode
│   ├── sniffer.py                   # Live capture via Scapy (lazy import)
│   ├── utils.py                      # Colored terminal output helpers
│   ├── detectors/
│   │   ├── port_scan.py               # Port scan detector
│   │   ├── syn_flood.py                # SYN flood detector
│   │   └── arp_spoof.py                 # ARP spoofing detector
│   └── dashboard/
│       ├── __init__.py                   # Flask app factory + SSE alert stream
│       ├── templates/index.html
│       └── static/ (style.css, app.js)
├── tests/                        # pytest unit tests (17 tests)
├── screenshots/                  # Dashboard and CLI screenshots
├── requirements.txt
├── requirements-live.txt
├── setup.py
└── README.md
```

## How detection works

Every detector is decoupled from where the traffic comes from — both the live Scapy sniffer and the demo simulator produce the same `PacketEvent` objects, so the exact same detection logic runs whether you're watching real traffic or the simulator. This also means the whole detection engine is fully unit-testable without ever touching a real socket.

Detectors use sliding time windows (e.g. "15+ distinct ports from one source within 5 seconds") rather than simple counters, so they react to bursts of activity rather than slow, easily-missed drips — and the `AlertManager` applies a cooldown per (category, source) pair so an ongoing attack doesn't flood the dashboard with duplicate alerts every millisecond.

## Responsible Use

Live capture mode is intended for networks and hosts you own or have explicit permission to monitor (e.g. your own machine, home lab, or a network you administer). Capturing traffic without authorization may violate wiretapping or computer-crime laws in your jurisdiction — use it responsibly. Demo mode uses entirely synthetic, simulated data and involves no real network activity.

## Troubleshooting

**`ModuleNotFoundError: No module named 'argus'`**
This almost always means you're one folder too deep. Run `pwd` — if you see `.../argus/argus` (i.e. you can `ls` and see files like `cli.py`, `models.py` directly), you're inside the *inner* package folder. Run `cd ..` to go up one level, then confirm with `ls` that you now see `README.md`, `setup.py`, and an `argus` folder (not loose `.py` files) before running any `python -m argus.cli` command.

**`ModuleNotFoundError: No module named 'colorama'` or `'flask'`**
The dependencies haven't been installed yet in your active environment. Run `pip install -r requirements.txt` (or `py -m pip install -r requirements.txt` on Windows) from the outer project folder first.

**`python: command not found` (Windows)**
Use `py` instead of `python` — see the Prerequisites section above.

## License

MIT — see [LICENSE](LICENSE).
