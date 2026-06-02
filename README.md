# 🔍 CodeAlpha — Task 1: Basic Network Sniffer

> **Cyber Security Internship** · Network Packet Capture & Analysis Tool

## 📋 Overview

A Python-based network sniffer that captures and analyses live network packets in real-time. Built with **Scapy** (preferred) and a raw socket fallback for cross-platform compatibility.

## ✨ Features

- **Dual Backend** — Scapy for full-featured sniffing; raw socket fallback when Scapy is unavailable
- **Protocol Parsing** — TCP, UDP, ICMP with detailed flag/payload inspection
- **BPF Filters** — Filter traffic by protocol, port, or host (Scapy backend)
- **Colour-Coded Output** — ANSI colours for easy protocol identification
- **Capture Summary** — Statistics table on exit showing packet breakdown
- **Windows Compatible** — UTF-8 encoding fix + L3 socket fallback for systems without Npcap

## 🛠️ Requirements

- Python 3.8+
- Scapy (`pip install scapy`)
- **Administrator / root privileges** (required for raw packet capture)
- Npcap (recommended on Windows) — [Download](https://npcap.com/#download)

## 🚀 Usage

```bash
# Capture 10 packets
python task1_network_sniffer.py -c 10

# Capture TCP traffic only
python task1_network_sniffer.py -f "tcp"

# Capture traffic on port 80
python task1_network_sniffer.py -f "tcp port 80"

# Capture indefinitely on specific interface
python task1_network_sniffer.py -i eth0

# Show help
python task1_network_sniffer.py --help
```

## 📁 Project Structure

```
task 1/
├── task1_network_sniffer.py    # Main sniffer application
├── secure_coding_report.txt    # Secure coding review report
└── README.md                   # This file
```

## 📊 Sample Output

```
 ╔══════════════════════════════════════════════════╗
 ║        CodeAlpha — Basic Network Sniffer         ║
 ║        Task 1 · Cyber Security Internship        ║
 ╚══════════════════════════════════════════════════╝
  Backend : scapy
  Time    : 2026-06-03 00:04:42

  [TCP]  00:04:42.123  192.168.1.5:54321 → 142.250.80.46:443  Flags=PA  PayloadLen=128
  [UDP]  00:04:42.456  192.168.1.5:52000 → 8.8.8.8:53          Len=45
  [ICMP] 00:04:42.789  192.168.1.5 → 8.8.4.4  Echo Request
```

## 🔐 Secure Coding Report

Includes a detailed vulnerability assessment (`secure_coding_report.txt`) covering:
- SQL Injection (CWE-89)
- OS Command Injection (CWE-78)
- Insecure Deserialization (CWE-502)
- Hard-coded Credentials (CWE-798)
- Weak Password Hashing (CWE-916)
- Path Traversal (CWE-22)

## 📝 License

This project was developed as part of the **CodeAlpha Cyber Security Internship**.

## 👤 Author

**Ameer Ahmad** — CodeAlpha Intern
