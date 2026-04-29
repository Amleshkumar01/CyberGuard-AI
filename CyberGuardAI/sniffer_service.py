"""
Standalone sniffer: run from project root with sudo for live capture.
  cd CyberGuardAI && sudo python sniffer_service.py
"""
import os
import sys
import django

# Project root = directory containing manage.py and this file
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "CyberGuardAI.settings")
django.setup()

from scapy.all import sniff, IP, TCP, UDP
import joblib
from detection.models import AttackLog

MODEL_PATH = os.path.join(BASE_DIR, "model", "attack_model.pkl")
if not os.path.isfile(MODEL_PATH):
    print("Model not found at", MODEL_PATH)
    sys.exit(1)
model = joblib.load(MODEL_PATH)


def _proto_num(packet):
    if TCP in packet:
        return 6.0
    if UDP in packet:
        return 17.0
    return 1.0


def _normalize_result(value):
    s = str(value).lower() if value is not None else "normal"
    if s in ("attack", "1", "malicious", "1.0"):
        return "attack"
    return "normal"


def handle_packet(packet):
    if IP not in packet:
        return
    try:
        size = float(len(packet))
        duration = 1.0
        bytes_t = size
        proto = _proto_num(packet)
        src_ip = getattr(packet[IP], "src", "") or ""
        dst_ip = getattr(packet[IP], "dst", "") or ""
        raw_result = model.predict([[size, duration, bytes_t, proto]])[0]
        result = _normalize_result(raw_result)

        AttackLog.objects.create(
            packet_size=size,
            flow_duration=duration,
            bytes_transferred=bytes_t,
            protocol=proto,
            result=result,
            src_ip=src_ip,
            dst_ip=dst_ip,
            host="",
        )
        print(packet[IP].src, "→", packet[IP].dst, "=>", result)
    except Exception as e:
        print("Packet error:", e)


if __name__ == "__main__":
    print("Starting live capture (Ctrl+C to stop)...")
    sniff(prn=handle_packet, store=False)
