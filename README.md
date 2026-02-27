# DPI Engine — Deep Packet Inspection System (Python)

> Deep Packet Inspection engine that classifies and optionally blocks network traffic.  
> Reads `.pcap` captures, inspects each flow, and writes a filtered `.pcap` output compatible with Wireshark.

---

## Table of Contents

1. [Quick Start](#1-quick-start)
2. [Project Structure](#2-project-structure)
3. [Building and Running](#3-building-and-running)
4. [Running on Windows](#4-running-on-windows)
5. [Running on Linux / macOS](#5-running-on-linux--macos)
6. [Architecture](#6-architecture)
7. [How SNI Extraction Works](#7-how-sni-extraction-works)
8. [Blocking Rules](#8-blocking-rules)
9. [Testing with Wireshark](#9-testing-with-wireshark)
10. [Generating Test Traffic](#10-generating-test-traffic)
11. [Understanding the Output](#11-understanding-the-output)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. Quick Start

**Requirements:** Python 3.8+ — no external libraries needed (stdlib only)

```bash
# Generate test traffic (or use your own Wireshark capture)
python3 generate_test_pcap.py

# Run the DPI engine
python3 main.py test_dpi.pcap output.pcap
```

You will be prompted to choose single-threaded or multi-threaded mode.  
Open `output.pcap` in Wireshark — blocked packets will be absent.

---

## 2. Project Structure

```
dpi_project/
│
├── main.py                       # ← Main entry point (run this)
├── generate_test_pcap.py         # Script to regenerate test traffic
├── test_dpi.pcap                 # Sample capture
├── output.pcap                   # Filtered output (created on run)
│
└── dpi_core/                     # Engine source code
    ├── dpi_types.py              # Data types (AppType, FiveTuple, Connection, …)
    ├── pcap_reader.py            # Read/write .pcap files
    ├── packet_parser.py          # Parse Ethernet/IP/TCP/UDP headers
    ├── sni_extractor.py          # TLS SNI, HTTP Host extraction
    ├── rule_manager.py           # IP/app/domain blocking rules
    ├── connection_tracker.py     # Per-flow state table
    ├── load_balancer.py          # LB threads (hash-based distribution)
    ├── fast_path.py              # FP threads (DPI + blocking decisions)
    └── dpi_engine.py             # Multi-threaded orchestrator
```

---

## 3. Building and Running

### Prerequisites

- **Python 3.8+**
- No external libraries needed — uses only the standard library

### Running

**Basic usage:**
```bash
python3 main.py test_dpi.pcap output.pcap
```

The engine will ask you to choose a mode:
```
╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE — Python                        ║
╠══════════════════════════════════════════════════════════════╣
║  Select processing mode:                                      ║
║    1) Single-threaded  (simple, low overhead)                 ║
║    2) Multi-threaded   (parallel, higher throughput)          ║
╚══════════════════════════════════════════════════════════════╝

Enter choice [1/2]:
```

**With blocking rules:**
```bash
python3 main.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

**Multi-threaded with custom thread count:**
```bash
python3 main.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --lbs 2 \
    --fps 4
```

### Options

| Option | Example | Description |
|--------|---------|-------------|
| `--block-ip <ip>` | `--block-ip 192.168.1.50` | Block all traffic from source IP |
| `--block-app <app>` | `--block-app YouTube` | Block by detected application |
| `--block-domain <dom>` | `--block-domain tiktok` | Block by domain substring |
| `--lbs <n>` | `--lbs 4` | Number of Load Balancer threads (multi-threaded only) |
| `--fps <n>` | `--fps 4` | Fast Path threads per LB (multi-threaded only) |

**Supported apps for `--block-app`:**  
`Google`, `YouTube`, `Facebook`, `Instagram`, `Twitter/X`, `Netflix`, `Amazon`,  
`Microsoft`, `Apple`, `WhatsApp`, `Telegram`, `TikTok`, `Spotify`, `Zoom`, `Discord`, `GitHub`, `Cloudflare`

---

---

## 4. Running on Windows

### Option 1: PowerShell (Recommended)

**Important:** PowerShell does **not** support `\` for line continuation (that is bash syntax).  
Use a single line, or use the backtick `` ` `` character instead.

**Single line:**
```powershell
python main.py test_dpi.pcap output.pcap --block-app YouTube --block-app TikTok --block-ip 192.168.1.50 --block-domain facebook
```

**Multi-line with backtick:**
```powershell
python main.py test_dpi.pcap output.pcap `
    --block-app YouTube `
    --block-app TikTok `
    --block-ip 192.168.1.50 `
    --block-domain facebook
```

**Install Python (if not already installed):**
1. Download from [python.org/downloads](https://www.python.org/downloads/)
2. During install, check **"Add Python to PATH"**
3. Verify: `python --version`

---

### Option 2: WSL — Windows Subsystem for Linux

WSL lets you run a full Linux environment inside Windows. Recommended if you prefer bash syntax.

**Step 1 — Install WSL:**

Open PowerShell as Administrator (right-click → "Run as administrator") and run:
```powershell
wsl --install
```
Restart your computer when prompted. After restart, Ubuntu opens automatically — create a username and password when asked.

**Step 2 — Install Python in WSL:**
```bash
sudo apt update
sudo apt install -y python3 python3-pip
```

**Step 3 — Navigate to the project:**

Your Windows files are accessible under `/mnt/c/` in WSL:
```bash
# Example: project is at C:\Users\YourName\Downloads\dpi_project
cd /mnt/c/Users/YourName/Downloads/dpi_project
```

**Step 4 — Run:**
```bash
python3 main.py test_dpi.pcap output.pcap
```

With blocking rules (bash `\` line continuation works in WSL):
```bash
python3 main.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

---

## 5. Running on Linux / macOS

### Prerequisites

Install Python 3.8+ if not already present:

```bash
# Ubuntu / Debian
sudo apt update && sudo apt install -y python3

# macOS (using Homebrew)
brew install python3
```

Verify: `python3 --version`

### Running

```bash
# Navigate to the project folder
cd /path/to/dpi_project

# Basic run
python3 main.py test_dpi.pcap output.pcap

# With blocking rules
python3 main.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook

# Multi-threaded with custom thread count
python3 main.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --lbs 2 \
    --fps 4
```

---

## 6. Architecture

### Single-Threaded Mode

```
PCAP Reader
     │
     ▼
Packet Parser  →  SNI/Host Extraction  →  Rule Check
     │
     ▼
Output Writer → output.pcap
```

### Multi-Threaded Mode

```
┌─────────────┐
│ PCAP Reader │   Reads packets from input .pcap file
└──────┬──────┘
       │ hash(5-tuple) % num_lbs
       ▼
┌──────────────────────┐
│   Load Balancers     │   2 LB threads (configurable with --lbs)
│   LB0  │  LB1        │   Each has its own input queue
└────┬───┴───┬─────────┘
     │       │  hash(5-tuple) % fps_per_lb
     ▼       ▼
┌────┴───────┴────┐
│ Fast Path Procs │   4 FP threads (2 per LB, configurable with --fps)
│ FP0 FP1 FP2 FP3│   Per-FP connection table — no locking needed
└────────┬────────┘
         │ forward/drop decision
         ▼
┌────────────────┐
│  Output Queue  │   Thread-safe queue
└────────┬───────┘
         ▼
┌────────────────┐
│ Output Writer  │   Writes forwarded packets to output.pcap
└────────────────┘
```

**Key design principle:** The same 5-tuple always hashes to the same FP thread.  
This means each flow's entire conversation is handled by one thread — no locking needed on the connection table.

---

## 7. How SNI Extraction Works

When you visit `https://www.youtube.com`, the very first TLS packet (Client Hello) contains the hostname in **plaintext** — before any encryption starts.

```
TLS Client Hello:
  Content Type: 0x16 (Handshake)
  Version: TLS 1.2
  ...
  Extensions:
    SNI Extension (type 0x0000):
      Server Name: "www.youtube.com"  ← extracted here!
```

The engine extracts this in `sni_extractor.py → SNIExtractor.extract()`, then maps it to an `AppType` in `dpi_types.py → sni_to_app_type()`.

For plain HTTP (port 80), the `Host:` header is extracted instead.  
For DNS (port 53), the queried domain is extracted.

---

## 8. Blocking Rules

Rules are checked in priority order:

1. **IP** — block by source IP (fastest, no DPI needed)
2. **App** — block by detected application (requires SNI/Host extraction)
3. **Domain** — block by domain substring match

Once a flow is blocked, **all subsequent packets** of that flow are dropped immediately (no re-inspection).

---

## 9. Testing with Wireshark

1. Run the engine to produce a filtered `output.pcap`
2. Open both `test_dpi.pcap` and `output.pcap` in Wireshark
3. Verify that blocked traffic (e.g., YouTube SNI packets, traffic from blocked IP) is absent from the output

**Tip:** In Wireshark, use the display filter `tls.handshake.extensions_server_name` to see SNI values.

---

## 10. Generating Test Traffic

```bash
python3 generate_test_pcap.py
```

Creates `test_dpi.pcap` containing:
- 16 TLS connections with SNI (Google, YouTube, Facebook, Instagram, Twitter, Amazon, Netflix, GitHub, Discord, Zoom, Telegram, TikTok, Spotify, Cloudflare, Microsoft, Apple)
- 2 HTTP connections (with Host headers)
- 4 DNS queries
- 5 packets from a "blocked" source IP (`192.168.1.50`)

---

## 11. Understanding the Output

```
╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                       ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:               77                             ║
║ Forwarded:                   71                             ║
║ Dropped:                      6                             ║
║ Active Flows:                39                             ║
╠══════════════════════════════════════════════════════════════╣
║                    APPLICATION BREAKDOWN                     ║
╠══════════════════════════════════════════════════════════════╣
║ Unknown              17  22.1% ####                         ║
║ YouTube               1   1.3%  ← detected via SNI, BLOCKED ║
╚══════════════════════════════════════════════════════════════╝

[Detected Applications / Domains]
  - www.youtube.com -> YouTube
  - www.facebook.com -> Facebook
  - ...
```

---

## 12. Troubleshooting

**`ModuleNotFoundError: No module named 'dpi_types'`**  
→ Always run from the project root: `python3 main.py ...` — not from inside `dpi_core/`

**Empty `output.pcap` / all packets dropped**  
→ Check that `--block-app` names match exactly (case-sensitive): `YouTube` not `youtube`

**Output pcap doesn't open in Wireshark**  
→ The file must start with the PCAP global header. Ensure the run completed without error.

**Slow processing on large captures**  
→ Choose multi-threaded mode and increase threads: `--lbs 4 --fps 4` creates 16 processing threads total.

---

## No External Dependencies

This project uses only Python standard library modules:  
`struct`, `threading`, `queue`, `dataclasses`, `enum`, `time`

No `pip install` needed.
