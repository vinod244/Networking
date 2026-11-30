# 🛡️ Enterprise Network Traffic Analyzer & Threat Detection Engine

> **Production-Grade Cyber Traffic Analysis & Real-Time Security Threat Intelligence Platform**  
> *Built with Python, Scapy, SQLite (WAL Mode), Streamlit, and Plotly.*

---

## 🌟 Executive Overview

The **Enterprise Network Traffic Analyzer** is an asynchronous, multi-threaded network security dashboard designed to capture, parse, index, and analyze live IPv4/IPv6 packet streams in real time. It features a **Rule-Based Anomaly & Threat Detection Engine** that automatically identifies port scans, bandwidth spikes/DoS floods, evasion scan flags (Xmas/Null scans), and suspicious target service probes.

Designed with enterprise software architecture best practices, the application features an asynchronous write queue to decouple high-frequency network packet sniffing from SQLite disk I/O, ensuring zero-packet-drop performance under heavy network loads. Additionally, a built-in **Synthetic Traffic Generator (Demo Mode)** allows complete feature evaluation and testing without requiring Administrator/Root network interface permissions.

---

## 🏛️ Modular System Architecture

```
                                  +-----------------------------+
                                  |   Network Interface (NIC)   |
                                  +--------------+--------------+
                                                 |
                                                 v
                                  +-----------------------------+
                                  |    Scapy Sniffer Engine     |
                                  | (Live / Synthetic Simulator)|
                                  +--------------+--------------+
                                                 |
                                                 v
                                  +-----------------------------+
                                  |  Real-Time Threat Analyzer  |
                                  |   (Sliding Window Rules)    |
                                  +--------------+--------------+
                                                 |
                                                 v
                                  +-----------------------------+
                                  |  Asynchronous Write Queue   |
                                  +--------------+--------------+
                                                 |
                                                 v
                                  +-----------------------------+
                                  | SQLite Database (WAL Mode)  |
                                  +--------------+--------------+
                                                 |
                                                 v
                                  +-----------------------------+
                                  |  Streamlit Cyber Dashboard  |
                                  |  (Live View, Charts, Alert) |
                                  +-----------------------------+
```

---

## 📂 Project Directory Structure

```
Networking/
├── config.py             # System constants, threat rule thresholds, and UI theme specs
├── database.py           # Thread-safe SQLite layer with WAL mode, indexing & batch write queue
├── analyzer.py           # Rule-based Threat & Anomaly Detection Engine (Port scan, DoS, Flags)
├── sniffer.py            # Async Scapy sniffer & Synthetic Traffic Generator (Demo Mode)
├── app.py                # Streamlit Web UI Dashboard with real-time analytics & alert feeds
├── requirements.txt      # Python package dependencies
└── README.md             # Technical documentation & portfolio guide
```

---

## 🚀 Key Features

### 1. Asynchronous Sniffing & Dual-Mode Execution
- **Live Scapy Capture:** Hooks into network interfaces to parse Ethernet, IP, IPv6, TCP, UDP, ICMP, DNS, and ARP headers.
- **Synthetic Traffic Generator (Demo Mode):** Automatically generates realistic web, DNS, and attack scenarios. Allows testing on machines without root privileges or Npcap drivers.

### 2. Advanced Rule-Based Threat Detection Engine
- **Port Scan Detection:** Tracks unique destination ports targeted by a single source IP over a sliding time window (e.g. 10 ports in 10s).
- **Traffic Flood / DoS Alerting:** Flags single-source packet rate spikes (>40 pkts/5s) or bandwidth exfiltration spikes (>60 KB/5s).
- **TCP Flag Anomaly Detection:** Flags stealth scan signatures including TCP **Null Scans** (no flags set), **Xmas Scans** (FIN+PSH+URG flags set), and **FIN Scans**.
- **High-Risk Port Probing:** Flags interactions targeting dangerous or unencrypted ports (FTP 21, Telnet 23, SMB/EternalBlue 445, MS-SQL 1433, RDP 3389, ADB 5555).

### 3. High-Performance Thread-Safe Storage
- **SQLite Write-Ahead Logging (WAL):** Prevents database locking (`OperationalError: database is locked`) during concurrent read/write operations.
- **Async Queue Worker:** Pushes parsed packet dicts to an in-memory queue; a background worker thread handles batch inserts atomically.
- **Indexed Schema:** Custom indexes on `timestamp`, `src_ip`, `dst_ip`, `protocol`, and `threat_level` ensure sub-second UI dashboard queries.

### 4. Interactive Streamlit Cyber Dashboard
- **Live Traffic Stream & Deep Packet Inspector:** Scrollable log with color-coded threat badges, TCP flag inspectors, and printable ASCII payload previews.
- **Threat Intelligence Feed:** Ranked incident alerts with operational mitigation guidance and severity distribution charts.
- **Bandwidth & Protocol Analytics:** Interactive Plotly line charts for bandwidth volume over time, protocol donut breakdown, and Top Talker source IPs.
- **Data Export:** Single-click CSV and JSON export options for SOC forensic auditing.

---

## 💻 Installation & Setup Guide

### 1. Prerequisites
- **Python 3.9+**
- **WinPcap / Npcap** (Windows users only, for live raw packet capture). *If Npcap is not installed, the application will automatically fall back to Synthetic Demo Mode.*

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the Dashboard & Background Service
The sniffer automatically runs as a continuous background daemon process, ensuring packet sniffing remains active even if you close the browser tab.

**Start the Dashboard (Auto-starts background capture on open):**
```bash
streamlit run app.py
```

**Manage the Background Sniffer Service via CLI:**
```bash
# Check service daemon status
python service.py status

# Start daemon service in background
python service.py start --mode LIVE

# Stop daemon service
python service.py stop

# Restart daemon service
python service.py restart
```

**Live Interface Mode (Windows - Run PowerShell as Administrator):**
```powershell
streamlit run app.py
```

---

## 🎯 Technical Interview & Portfolio Presentation Guide

When showcasing this project to hiring managers or technical interviewers, highlight the following engineering decisions:

1. **Decoupled Asynchronous Architecture:**  
   *Explain how network sniffing is CPU/I-O intensive. Explain why you implemented `queue.Queue` and a dedicated `DBWriterThread` so Scapy's packet callback handler never blocks on SQLite disk writes.*
2. **Concurrency & SQLite WAL Mode:**  
   *Demonstrate your knowledge of SQLite database internals—explaining how WAL (Write-Ahead Logging) enables simultaneous read queries from Streamlit while the background thread writes new packet records.*
3. **Sliding-Window State Management:**  
   *Explain how `analyzer.py` utilizes `collections.deque` structures with time-based pruning to perform $O(1)$ amortized state tracking for real-time anomaly detection.*
4. **Resilience & Fallback Engineering:**  
   *Show how `check_privileges()` detects system permissions and seamlessly falls back to a realistic Synthetic Traffic Generator, making the app 100% runnable in any sandbox environment.*
