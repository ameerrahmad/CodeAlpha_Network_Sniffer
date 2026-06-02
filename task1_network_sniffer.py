#!/usr/bin/env python3
"""
=======================================================
  CodeAlpha Internship — Task 1: Basic Network Sniffer
  Author  : [Your Name]
  Purpose : Capture & analyse live network packets using
            scapy (preferred) with a socket fallback.
=======================================================
"""

import sys
import os
import datetime

# ── Force UTF-8 output on Windows consoles ────────────
if sys.platform == "win32":
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

# ── Try scapy first, fall back to raw socket ──────────
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
    BACKEND = "scapy"
except ImportError:
    import socket
    import struct
    BACKEND = "socket"

# ─────────────────────────────────────────────────────
#  ANSI colour helpers
# ─────────────────────────────────────────────────────
RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
MAGENTA= "\033[95m"

def banner():
    print(f"""
{CYAN}{BOLD}
 ╔══════════════════════════════════════════════════╗
 ║        CodeAlpha — Basic Network Sniffer         ║
 ║        Task 1 · Cyber Security Internship        ║
 ╚══════════════════════════════════════════════════╝
{RESET}  Backend : {YELLOW}{BACKEND}{RESET}
  Time    : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
""")

# ─────────────────────────────────────────────────────
#  Packet counter
# ─────────────────────────────────────────────────────
stats = {"total": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}

# ─────────────────────────────────────────────────────
#  ── SCAPY BACKEND ────────────────────────────────────
# ─────────────────────────────────────────────────────
def process_scapy_packet(pkt):
    stats["total"] += 1
    ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

    if not pkt.haslayer(IP):
        stats["OTHER"] += 1
        return

    ip   = pkt[IP]
    src  = ip.src
    dst  = ip.dst
    proto= ip.proto

    # ── TCP ──────────────────────────────────────────
    if pkt.haslayer(TCP):
        stats["TCP"] += 1
        tcp  = pkt[TCP]
        flags= tcp.sprintf("%flags%")
        payload_len = len(bytes(tcp.payload)) if tcp.payload else 0
        payload_preview = ""
        if pkt.haslayer(Raw):
            raw = bytes(pkt[Raw].load)
            try:
                preview = raw[:80].decode("utf-8", errors="replace").replace("\n"," ")
            except Exception:
                preview = raw[:40].hex()
            payload_preview = f"\n    {MAGENTA}Payload : {preview}{RESET}"

        print(f"  {GREEN}[TCP]{RESET}  {ts}  "
              f"{YELLOW}{src}:{tcp.sport}{RESET} → "
              f"{YELLOW}{dst}:{tcp.dport}{RESET}  "
              f"Flags={CYAN}{flags}{RESET}  "
              f"PayloadLen={payload_len}"
              f"{payload_preview}")

    # ── UDP ──────────────────────────────────────────
    elif pkt.haslayer(UDP):
        stats["UDP"] += 1
        udp = pkt[UDP]
        print(f"  {CYAN}[UDP]{RESET}  {ts}  "
              f"{YELLOW}{src}:{udp.sport}{RESET} → "
              f"{YELLOW}{dst}:{udp.dport}{RESET}  "
              f"Len={udp.len}")

    # ── ICMP ─────────────────────────────────────────
    elif pkt.haslayer(ICMP):
        stats["ICMP"] += 1
        icmp = pkt[ICMP]
        icmp_types = {0:"Echo Reply", 8:"Echo Request", 3:"Dest Unreachable",
                      11:"Time Exceeded"}
        type_name = icmp_types.get(icmp.type, f"Type {icmp.type}")
        print(f"  {RED}[ICMP]{RESET} {ts}  "
              f"{YELLOW}{src}{RESET} → "
              f"{YELLOW}{dst}{RESET}  {type_name}")

    # ── OTHER ─────────────────────────────────────────
    else:
        stats["OTHER"] += 1
        print(f"  [IPv{ip.version}] {ts}  {src} → {dst}  Proto={proto}")


def run_scapy(count, iface, bpf_filter):
    print(f"  {BOLD}Sniffing {count or '∞'} packets "
          f"(filter='{bpf_filter or 'all'}') ...{RESET}\n")
    try:
        sniff(
            iface   = iface or None,
            filter  = bpf_filter or None,
            count   = count or 0,
            prn     = process_scapy_packet,
            store   = False
        )
    except RuntimeError as e:
        if "winpcap" in str(e).lower() or "npcap" in str(e).lower():
            # Npcap/WinPcap not installed — use Layer 3 socket fallback
            from scapy.config import conf
            print(f"  {YELLOW}[!] No pcap driver — falling back to L3 socket ...{RESET}\n")
            try:
                sniff(
                    opened_socket = conf.L3socket(),
                    filter  = None,          # BPF not available without pcap
                    count   = count or 0,
                    prn     = process_scapy_packet,
                    store   = False
                )
            except (PermissionError, OSError) as pe:
                print(f"\n  {RED}ERROR: Administrator privileges required!{RESET}")
                print(f"  {YELLOW}→ Right-click your terminal and 'Run as Administrator'{RESET}")
                print(f"  {YELLOW}→ Or install Npcap: https://npcap.com/#download{RESET}\n")
                sys.exit(1)
        else:
            raise
    except KeyboardInterrupt:
        pass


# ─────────────────────────────────────────────────────
#  ── SOCKET FALLBACK BACKEND ──────────────────────────
# ─────────────────────────────────────────────────────
def parse_ip_header(data):
    iph = struct.unpack("!BBHHHBBH4s4s", data[:20])
    version_ihl = iph[0]
    ihl  = (version_ihl & 0xF) * 4
    proto= iph[6]
    src  = socket.inet_ntoa(iph[8])
    dst  = socket.inet_ntoa(iph[9])
    return ihl, proto, src, dst

def parse_tcp_header(data):
    tcph = struct.unpack("!HHLLBBHHH", data[:20])
    sport, dport = tcph[0], tcph[1]
    flags_byte   = tcph[5]
    flag_map = {0x02:"SYN", 0x10:"ACK", 0x01:"FIN",
                0x04:"RST", 0x18:"PSH+ACK", 0x12:"SYN+ACK"}
    flags = flag_map.get(flags_byte & 0x3F, f"0x{flags_byte:02x}")
    return sport, dport, flags

def parse_udp_header(data):
    udph = struct.unpack("!HHHH", data[:8])
    return udph[0], udph[1], udph[2]

def run_socket(count):
    print(f"  {BOLD}Sniffing with raw socket (root required) ...{RESET}\n")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        s.bind(("0.0.0.0", 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    except PermissionError:
        print(f"  {RED}ERROR: root / administrator privileges required.{RESET}")
        sys.exit(1)

    captured = 0
    try:
        while True:
            raw_data, _ = s.recvfrom(65535)
            ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
            ihl, proto, src, dst = parse_ip_header(raw_data)
            payload = raw_data[ihl:]

            if proto == 6 and len(payload) >= 20:   # TCP
                stats["TCP"] += 1
                sport, dport, flags = parse_tcp_header(payload)
                print(f"  {GREEN}[TCP]{RESET}  {ts}  "
                      f"{YELLOW}{src}:{sport}{RESET} → "
                      f"{YELLOW}{dst}:{dport}{RESET}  Flags={CYAN}{flags}{RESET}")
            elif proto == 17 and len(payload) >= 8:  # UDP
                stats["UDP"] += 1
                sport, dport, length = parse_udp_header(payload)
                print(f"  {CYAN}[UDP]{RESET}  {ts}  "
                      f"{YELLOW}{src}:{sport}{RESET} → "
                      f"{YELLOW}{dst}:{dport}{RESET}  Len={length}")
            elif proto == 1:                          # ICMP
                stats["ICMP"] += 1
                print(f"  {RED}[ICMP]{RESET} {ts}  "
                      f"{YELLOW}{src}{RESET} → {YELLOW}{dst}{RESET}")
            else:
                stats["OTHER"] += 1

            stats["total"] += 1
            captured += 1
            if count and captured >= count:
                break

    except KeyboardInterrupt:
        pass
    finally:
        s.close()


# ─────────────────────────────────────────────────────
#  Summary
# ─────────────────────────────────────────────────────
def print_summary():
    print(f"""
{BOLD}{CYAN}
 ┌─────────────────────────────────┐
 │         Capture Summary         │
 ├──────────────┬──────────────────┤
 │ Total        │ {stats['total']:<16} │
 │ TCP          │ {stats['TCP']:<16} │
 │ UDP          │ {stats['UDP']:<16} │
 │ ICMP         │ {stats['ICMP']:<16} │
 │ Other        │ {stats['OTHER']:<16} │
 └──────────────┴──────────────────┘
{RESET}""")


# ─────────────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────────────
def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="CodeAlpha Task 1 — Basic Network Sniffer"
    )
    parser.add_argument("-c", "--count",  type=int, default=0,
                        help="Number of packets to capture (0 = infinite)")
    parser.add_argument("-i", "--iface",  type=str, default="",
                        help="Network interface (scapy only, e.g. eth0)")
    parser.add_argument("-f", "--filter", type=str, default="",
                        help="BPF filter string (scapy only, e.g. 'tcp port 80')")
    args = parser.parse_args()

    banner()

    if BACKEND == "scapy":
        run_scapy(args.count, args.iface, args.filter)
    else:
        run_socket(args.count)

    print_summary()


if __name__ == "__main__":
    main()
