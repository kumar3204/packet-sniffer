# 🔍 Advanced AI-Based Packet Sniffer & Threat Detection System

<div align="center">

![Python](https://img.shields.io/badge/Python-3.14-blue?style=for-the-badge&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.0.3-green?style=for-the-badge&logo=flask)
![Scapy](https://img.shields.io/badge/Scapy-2.5.0-orange?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)
![Platform](https://img.shields.io/badge/Platform-Windows%2011-blue?style=for-the-badge&logo=windows)

**B.Tech Final Year Mini Project | Cybersecurity | **

[Features](#features) • [Installation](#installation) • [Usage](#usage) • [Screenshots](#screenshots) • [Architecture](#architecture)

</div>

---

## 📌 Project Overview

A **real-time network packet sniffer** with AI-powered threat detection, built using Python, Flask, and Scapy. It captures live network packets, detects threats automatically, tracks IP locations on a world map, and displays everything on a professional live web dashboard.

> ✅ **100% Real Packets** — Not simulated. Captures actual network traffic using Scapy.

---

## ✨ Features

| Feature | Description |
|--------|-------------|
| 📡 **Live Packet Capture** | Real packets from WiFi/Ethernet using Scapy + Npcap |
| 🚨 **Threat Detection** | Detects Port Scan, DDoS, Brute Force, Suspicious Ports |
| 🤖 **AI Anomaly Scoring** | Z-score statistical analysis — scores every packet 0-100 |
| 🗺️ **GeoIP World Map** | Locates external IPs on a live world map |
| 📊 **Real-time Graphs** | Live charts — Packets/sec, Protocol pie, Cumulative |
| 🔍 **Payload Viewer** | Raw Hex + ASCII dump of packet payload |
| 📁 **CSV + PCAP Export** | Export for Excel analysis and Wireshark inspection |
| 🔎 **Protocol Filter** | Filter by TCP, UDP, ICMP, DNS, HTTP, HTTPS |

---

## 🖥️ Dashboard — 6 Tabs

```
📡 Live Packets  |  🚨 Threat Monitor  |  📊 Graphs  |  🔍 Payload  |  🗺️ Geo Map  |  🤖 AI Analysis
```

---

## 🛠️ Technology Stack

```
Backend:    Python 3.14, Flask 3.0.3, Flask-SocketIO 5.3.6, Scapy 2.5.0
Frontend:   HTML5, CSS3, JavaScript, Chart.js 4.4, Socket.IO 4.7
Driver:     Npcap 1.88 (Windows packet capture)
GeoIP:      ip-api.com (Free API)
AI Engine:  Z-score anomaly detection (Statistical ML)
```

---

## 📁 Project Structure

```
packet-sniffer/
├── app.py                  ← Flask server + REST API routes
├── packet_sniffer.py       ← Scapy packet capture engine
├── threat_detector.py      ← Rule-based threat detection (6 types)
├── geo_ai.py               ← GeoIP lookup + AI anomaly scoring
├── start_sniffer.bat       ← One-click Windows launcher
├── requirements.txt        ← Python dependencies
├── templates/
│   └── index.html          ← Dashboard UI (6 tabs)
└── static/
    ├── style.css           ← Dark terminal theme
    └── script.js           ← WebSocket client + live charts
```

---

## ⚙️ Installation

### Prerequisites
- Windows 11 (or Linux/macOS)
- Python 3.x
- Administrator privileges (for packet capture)

### Step 1 — Install Npcap (Windows only)
```
Download from: https://npcap.com/#download
✅ Check "Install Npcap in WinPcap API-compatible Mode"
```

### Step 2 — Clone the Repository
```bash
git clone https://github.com/kumar3204/packet-sniffer.git
cd packet-sniffer
```

### Step 3 — Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4 — Run the Project
```bash
# Run as Administrator!
python app.py
```

### Step 5 — Open Dashboard
```
http://127.0.0.1:5000
```

---

## 🚀 Usage

1. Open browser → `http://127.0.0.1:5000`
2. Select network interface (WiFi/Ethernet) from dropdown
3. Choose protocol filter (ALL / TCP / UDP / DNS etc.)
4. Click **▶ START** to begin capture
5. Watch live packets, threats, and map in real time!
6. Click **↓ CSV** or **↓ PCAP** to export data

---

## 🏗️ System Architecture

```
┌─────────────────────────────────────────┐
│         NETWORK INTERFACES              │
│   WiFi (wlan0) | Ethernet (eth0)        │
└──────────────────┬──────────────────────┘
                   │ Raw packets
┌──────────────────▼──────────────────────┐
│           CAPTURE ENGINE                │
│   Npcap Driver → Scapy sniff()          │
│   parse_packet() → Protocol Detection  │
└──────────────────┬──────────────────────┘
                   │ Packet dict
┌──────────────────▼──────────────────────┐
│           ANALYSIS LAYER                │
│  ┌──────────┐ ┌────────┐ ┌──────────┐  │
│  │ Threat   │ │   AI   │ │  GeoIP   │  │
│  │ Detector │ │ Scorer │ │ Lookup   │  │
│  └──────────┘ └────────┘ └──────────┘  │
└──────────────────┬──────────────────────┘
                   │ WebSocket (SocketIO)
┌──────────────────▼──────────────────────┐
│         BROWSER DASHBOARD               │
│  Live Table | Threats | Map | AI | Graph│
└─────────────────────────────────────────┘
```

---

## 🚨 Threat Detection (6 Types)

| Threat | Level | How Detected |
|--------|-------|-------------|
| Port Scan | 🔴 CRITICAL | >15 unique ports in 10 seconds |
| DDoS Flood | 🔴 CRITICAL | >50 packets/second from one IP |
| Brute Force | 🟠 HIGH | >10 SSH/FTP/RDP attempts in 30s |
| Suspicious Port | 🟠 HIGH | Metasploit (4444), Tor, Telnet |
| ICMP Flood | 🟡 MEDIUM | ICMP packet >1400 bytes |
| Cleartext Protocol | 🟢 LOW | HTTP/Telnet/FTP unencrypted |

---

## 🤖 AI Threat Scoring

```
Score 0-100 per packet:
  0-30  → NORMAL     (green)
  31-60 → SUSPICIOUS (amber)
  61-100→ THREAT     (red)

Algorithms used:
  📦 Z-score packet size anomaly:  z = |x - μ| / σ
  ⏱️ Inter-arrival timing analysis: if IAT < 1ms → +25
  🔢 Shannon entropy (port scan):  H = -Σ p(x)*log2(p(x))
  🌍 Geographic risk scoring:      trusted ISP → -10 score
```

---

## 📊 Test Results

```
✅ Total Packets Captured : 3,422
✅ Threats Detected       : 604
✅ Countries Identified   : 6 (India, USA, Canada, France, Australia)
✅ Detection Latency      : < 1 millisecond
✅ AI Score Range         : 0-100
```

---

## 🌍 GeoIP Results

| Country | City | ISP |
|---------|------|-----|
| 🇮🇳 India | Hyderabad | Bharti Airtel |
| 🇦🇺 Australia | Sydney | Google LLC |
| 🇨🇦 Canada | Montreal | Google LLC |
| 🇨🇦 Canada | Toronto | Microsoft Corp |
| 🇫🇷 France | Paris | Cloudflare Inc |
| 🇺🇸 USA | San Jose | Amazon AWS |

---

## 📋 Requirements

```
flask==3.0.3
flask-socketio==5.3.6
scapy==2.5.0
eventlet==0.33.3
python-dotenv==1.0.1
gevent==26.5.0
gevent-websocket==0.10.1
```

---

## ⚠️ Legal Notice

> This tool is for **educational and authorized network monitoring only**.
> Using packet sniffers on networks without permission is **illegal**.
> Always obtain proper authorization before capturing network traffic.

---

## 👨‍💻 Author

**Prasanna Kumar**
- Roll No: **23AJ1A4715**
- B.Tech CSE (Cybersecurity)
- GitHub: [@kumar3204](https://github.com/kumar3204)

---

## 📄 License

MIT License — Free to use for educational purposes.

---

<div align="center">
⭐ Star this repo if you found it useful!
</div>

