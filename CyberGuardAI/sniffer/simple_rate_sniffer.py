from __future__ import annotations
import os
import sys
import time
import socket
from collections import defaultdict, deque

import django
from scapy.all import IP, TCP, UDP, sniff

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "CyberGuardAI.settings")
django.setup()

from detection.models import AttackLog  # noqa: E402
from sniffer.audio_utils import play_alarm as play_alarm_any  # noqa: E402

# ===== Tunables =====
WINDOW = 5
PORT_THRESHOLD = 25
IGNORE_PORTS = {80, 443, 53}


def get_my_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("8.8.8.8", 80))
    ip = s.getsockname()[0]
    s.close()
    return ip


MY_IP = get_my_ip()
print(f"[CyberGuard] Self IP ignored for detection: {MY_IP}")

# Store (time, port) per src IP
hits: dict[str, deque] = defaultdict(deque)


def play_alarm():
    alarm_path = os.path.join(BASE_DIR, "model", "alarm.wav")
    play_alarm_any(alarm_path)


def log_flow(pkt, src, dst, sport, dport, proto_name, is_attack, reason=""):
    AttackLog.objects.create(
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        protocol=6.0 if proto_name == "TCP" else 17.0 if proto_name == "UDP" else 1.0,
        protocol_name=proto_name,
        host="",
        result="attack" if is_attack else "normal",
        attack_type="Port Scan" if is_attack else "Normal Traffic",
        alert_reason=reason,
        soc_alert=is_attack,
        total_packets=1,
        packet_size=float(len(pkt)),
        bytes_transferred=float(len(pkt)),
    )


def handle_packet(pkt):
    if IP not in pkt:
        return

    src = pkt[IP].src
    dst = pkt[IP].dst
    now = time.time()

    proto_name = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "IP"
    sport = int(pkt[TCP].sport) if TCP in pkt else int(pkt[UDP].sport) if UDP in pkt else 0
    dport = int(pkt[TCP].dport) if TCP in pkt else int(pkt[UDP].dport) if UDP in pkt else 0

    # ===== Always log for Live Flow table =====
    is_attack = False
    reason = ""

    # ===== Detection logic (only for TCP scans) =====
    if TCP in pkt and src != MY_IP and dport not in IGNORE_PORTS:
        dq = hits[src]
        dq.append((now, dport))

        while dq and now - dq[0][0] > WINDOW:
            dq.popleft()

        unique_ports = {p for _, p in dq}

        if len(unique_ports) >= PORT_THRESHOLD:
            is_attack = True
            reason = f"{len(unique_ports)} ports in {WINDOW}s from {src}"

            print("\n🚨 PORT SCAN DETECTED 🚨")
            print(f"Attacker: {src}")
            print(reason, "\n")

            play_alarm()
            dq.clear()

    # ===== Log to DB =====
    log_flow(pkt, src, dst, sport, dport, proto_name, is_attack, reason)


def main():
    iface = sys.argv[1] if len(sys.argv) > 1 else "wlo1"
    print(f"[CyberGuard] Port-scan sniffer running on {iface}")
    sniff(iface=iface, prn=handle_packet, store=False)


if __name__ == "__main__":
    main()