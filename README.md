<div align="center">

# 🧬 The Genetic Firewall

### *An Adaptive Packet-Filtering Firewall Powered by Darwinian Evolution*

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io/)
[![Plotly](https://img.shields.io/badge/Charts-Plotly-3F4F75?style=for-the-badge&logo=plotly&logoColor=white)](https://plotly.com/)
[![Scapy](https://img.shields.io/badge/Packets-Scapy-00A98F?style=for-the-badge)](https://scapy.net/)
[![Rust](https://img.shields.io/badge/Phase%206-Rust%20Planned-DEA584?style=for-the-badge&logo=rust&logoColor=black)](#%EF%B8%8F-roadmap-progress)

> **A firewall that evolves its own packet-filtering rules using a Genetic Algorithm — adapting to live network attacks the same way a biological immune system adapts to new pathogens.**

[Features](#-highlights) • [Architecture](#-live-architecture) • [Quick Start](#-quick-start) • [Dashboard](#-cyber-command-web-dashboard) • [How It Works](#-how-it-works) • [Roadmap](#%EF%B8%8F-roadmap-progress)

</div>

---

## ✨ Highlights

- **🧬 Real-Time Evolutionary Defense:** Continuously evolves an ordered 8-rule firewall (`96`-bit genome) against live traffic streams using tournament selection, crossover, mutation, elitism, and random immigrants to adapt rapidly when attacks begin.
- **🛡️ Live Filtering Proxy + Protected Server:** `PacketFilterProxy` (`127.0.0.1:8888`) intercepts live packets, drops malicious traffic before it reaches `TargetServer` (`127.0.0.1:8889`), and keeps legitimate requests flowing.
- **🧠 Zero-Cheat Behavioral Labeling:** `HeuristicLabeler` identifies **SYN Floods** (single-IP and `/24` subnet rates), **Port Scans**, and **UDP Floods** over sliding time windows without peeking at simulator tags.
- **🛟 Production-Style Safety Guards:**
  - **Immutable Safety Rules:** Pins `ALLOW TCP -> port 22` (SSH) at the top so evolution can never lock you out.
  - **Backup & Auto-Rollback:** Probes live `Proxy -> Server` connectivity after applying new rules and automatically rolls back if normal traffic fails.
  - **Smart Rate Limiting:** Re-evaluates the *currently active* ruleset against the latest traffic snapshot—skipping redundant swaps during calm periods while triggering instant updates when an attack hits.
- **🐧 OS Firewall Dry-Run Translation:** Generates ready-to-inspect **Linux `iptables`** (`logs/rules_iptables.sh`) and **macOS `pf` / `pfctl`** (`logs/rules_pf.conf`) rule scripts.
- **🎛️ Cyber Command Web Dashboard:** Flamboyant dark-mode Streamlit + Plotly HUD with live Start / Pause / Resume / Reset controls, one-click attack buttons, live GA hyperparameter tuning, and experiment history replay.

---

## 🏗 Live Architecture

```mermaid
flowchart LR
    Traffic["LiveTrafficStream / Terminal 2 Attack"] -->|UDP Packets| Proxy["PacketFilterProxy (127.0.0.1:8888)"]
    Proxy -->|"DROP Match"| Trash["Silently Discarded"]
    Proxy -->|"ALLOW Match"| Server["TargetServer (127.0.0.1:8889)"]
    Proxy -->|"Tap (metadata stripped)"| Buffer["RollingTrafficBuffer (deque + Lock)"]
    Buffer --> Labeler["HeuristicLabeler (SYN / Scan / UDP)"]
    Labeler --> GA["Continuous GAEngine (Elites + Immigrants)"]
    GA -->|"Champion Ruleset"| Applier["RuleApplier (Safety + Rate Limit + Health Rollback)"]
    Applier -->|"Hot-Swap Active Rules"| Proxy
    Applier --> Exports["logs/best_rules.txt, generations.jsonl, iptables & pf"]
    UI["Streamlit Cyber Command UI"] <-->|"Start / Pause / Tune / Attack"| Proxy
    UI <--> GA
```

---

## 🚀 Quick Start

### 1. Clone & Install
```bash
git clone https://github.com/Aksh-19/genetic-firewall.git
cd genetic-firewall

python3 -m venv .venv
source .venv/bin/activate
make setup
```

### 2. Launch the Cyber Command Web Dashboard *(Recommended)*
```bash
make dashboard
# or: python src/main.py dashboard
```
Open **`http://localhost:8501`** in your browser:
1. Click **🚀 Start** in the sidebar (`⏸ Pause` preserves your generation & evolved rules; `▶ Resume` continues; `🔄 Reset` restarts from Gen `#0`).
2. Fire on-demand attacks with **🔥 SYN Flood**, **🔍 Port Scan**, or **🌊 UDP Flood** (or let **Auto-Cycle** rotate through attack phases automatically).
3. Tune **Mutation Rate**, **Random Immigrants**, and **Update Cooldown** live, or trigger **⏪ Manual Rollback**.

---

## 💻 CLI Modes

### Live Protected Terminal Mode (Rich HUD + Optional 2nd-Terminal Attack)
Start the proxy, backend target server, live traffic stream, and Rich terminal UI in **Terminal 1**:
```bash
make live
# or keep traffic calm until you attack manually:
python src/main.py live --no-auto-cycle
```

Launch simulated attacks straight at the live Firewall Proxy (`127.0.0.1:8888`) from **Terminal 2**:
```bash
python src/main.py attack --type syn-flood --count 300
python src/main.py attack --type port-scan --count 250
python src/main.py attack --type udp-flood --count 300
```

> **Optional Real Interface Sniffing:** Pass `--mode sniffer --iface en0` with `sudo` (`--no-enforce` runs observe-only mode without the proxy).

### Static Benchmark Mode (Phase 3)
Generate a reproducible `1,000`-packet dataset (`dataset.json` + `dataset.pcap`) and evolve rules offline with a fitness progression plot saved to `logs/fitness_history.png`:
```bash
python src/traffic/simulator.py
make static
```

---

## 🧬 How It Works

<details>
<summary><b>1. Binary Chromosome Encoding (12 Bits per Rule &times; 8 Rules = 96 Bits)</b></summary>

Each candidate firewall individual is a binary string sliced into 12-bit genes and evaluated top-to-bottom (**First Match Wins**):

| Bit Range | Width | Field | Decoded Values |
|---|---|---|---|
| `0..1` | 2 bits | **Protocol** | `ANY`, `TCP`, `UDP` |
| `2..4` | 3 bits | **Destination Port** | `ANY (*)`, `80` (HTTP), `443` (HTTPS), `53` (DNS), `22` (SSH) |
| `5..6` | 2 bits | **TCP Flags** | `ANY`, `SYN_ONLY` (`[SYN, !ACK]`), `ACK` |
| `7` | 1 bit | **Action** | `0` = `ALLOW`, `1` = `DROP` |
| `8..11` | 4 bits | **Source IP CIDR** | `ANY`, `192.168.1.0/24`, `10.0.0.0/8`, `172.16.0.0/16`, `203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`, `127.0.0.0/8` |

</details>

<details>
<summary><b>2. Asymmetric Fitness Scoring</b></summary>

Letting an attack slip through is penalized more heavily than blocking a benign packet, preventing the GA from converging on naive "allow everything" or "drop everything" solutions:

| Outcome | Meaning | Weight |
|---|---|---|
| 🟢 **True Positive (TP)** | Malicious packet `DROP`ped | **`+1.0`** |
| 🟢 **True Negative (TN)** | Legitimate packet `ALLOW`ed | **`+1.0`** |
| 🔴 **False Negative (FN)** | Malicious packet `ALLOW`ed *(dangerous)* | **`-2.0`** |
| 🟠 **False Positive (FP)** | Legitimate packet `DROP`ped *(annoying)* | **`-1.5`** |

</details>

<details>
<summary><b>3. Behavioral Heuristic Thresholds (Configured in <code>configs/default.yaml</code>)</b></summary>

| Attack Signature | Sliding Window Rule (`window_seconds: 5.0`) |
|---|---|
| **SYN Flood** | `>= 10` pure `SYN` (`!ACK`) packets from one IP **or** `>= 18` across a `/24` subnet |
| **Port Scan** | `>= 6` distinct destination ports probed by one source IP |
| **UDP Flood** | `>= 15` UDP packets from one IP **or** `>= 20` across a `/24` subnet |

</details>

---

## 🗺️ Roadmap Progress

| Phase | Deliverable | Status |
|---|---|---|
| **0** | Repository skeleton, `Makefile`, `pyproject.toml`, config | ✅ Complete |
| **1** | Traffic simulator (`dataset.json` / `.pcap`) & Scapy sniffer | ✅ Complete |
| **2** | Pure GA core engine (One-Max verified, operators, random immigrants) | ✅ Complete |
| **3** | CIDR rule decoder, first-match-wins evaluator, asymmetric fitness | ✅ Complete |
| **4** | Rolling thread-safe buffer, heuristic labeler, live adaptation, JSONL logs | ✅ Complete |
| **5** | Filtering proxy, target server, safety rules, rollback, `iptables`/`pf` dry-run | ✅ Complete |
| **6** | Rust hot-loop packet evaluator & 100K-packet benchmark (`rust_engine/`) | 🔜 Planned |
| **7** | Flamboyant Streamlit + Plotly Cyber Command web dashboard | ✅ Complete |

---

## 📁 Project Structure

```text
genetic-firewall/
├── configs/default.yaml          # GA, traffic buffer, labeler, proxy & logging hyperparameters
├── logs/                         # Runtime exports (best_rules.txt, generations.jsonl, iptables/pf)
├── rust_engine/                  # Phase 6 Rust packet filter scaffold (Cargo.toml, src/main.rs)
├── src/
│   ├── main.py                   # Click CLI & Rich live terminal HUD (live, attack, static, dashboard)
│   ├── ga/                       # Evolutionary core (chromosome, population, operators, fitness, engine)
│   ├── traffic/                  # RollingTrafficBuffer, HeuristicLabeler, LiveTrafficStream, LiveSniffer
│   ├── firewall/                 # Rule CIDR decoder, evaluator, exporter, proxy/applier/translators
│   └── dashboard/                # Streamlit Cyber Command UI (app.py, charts.py, controller.py)
└── tests/                        # Unit & integration tests (GA, traffic, evaluator, applier, UI)
```

---

## 🧪 Testing & Linting

```bash
# Run full test suite (GA, simulator/labeler, evaluator, proxy/rollback, Streamlit AppTest)
make test

# Lint & formatting checks
make lint
```

---

## 🛠 Tech Stack

- **Core & Networking:** Python 3.9+, `scapy`, `numpy`, `pyyaml`, `ipaddress`, `socket`, `threading`
- **CLI & Terminal UI:** `click`, `rich`, `matplotlib`
- **Web Dashboard:** `streamlit`, `plotly`, `pandas`
- **Testing & Quality:** `pytest`, `flake8`, `black`
- **Future Hot Path:** Rust (`serde`, `serde_json` — Phase 6)
