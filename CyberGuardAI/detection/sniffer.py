from scapy.all import sniff, IP, TCP, UDP, Raw
from scapy.layers.inet6 import IPv6
from .models import AttackLog
import joblib
import os
import re

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "model", "attack_model.pkl")

model = None
if os.path.isfile(MODEL_PATH):
    model = joblib.load(MODEL_PATH)

# Keep track of live packet count
live_count = 0

# Standard IP protocol numbers: 6=TCP, 17=UDP, 1=ICMP
def _proto_num(packet):
    if TCP in packet:
        return 6.0
    if UDP in packet:
        return 17.0
    return 1.0


def _normalize_result(value):
    """Ensure result is string 'attack' or 'normal' for DB and UI."""
    if value is None:
        return "normal"
    s = str(value).lower()
    if s in ("attack", "1", "malicious", "1.0"):
        return "attack"
    return "normal"


def _extract_host_from_packet(packet):
    """
    Extract website/host from TCP payload:
    - Port 443: TLS Client Hello SNI (Server Name Indication)
    - Port 80: HTTP Host header
    """
    host = ""
    if TCP not in packet or Raw not in packet:
        return host
    try:
        tcp = packet[TCP]
        payload = bytes(packet[Raw].load)
        dport = tcp.dport

        # HTTPS (port 443): extract SNI from TLS Client Hello
        if dport == 443 and len(payload) > 47:
            # TLS record: type(1)=0x16, version(2), length(2), then handshake
            if payload[0] == 0x16 and payload[1:3] in (b'\x03\x01', b'\x03\x02', b'\x03\x03'):
                # Handshake: type(1)=0x01, length(3), version(2), random(32) -> off 43
                if payload[5] != 0x01:
                    return host
                off = 5 + 1 + 3 + 2 + 32  # after random = 43
                # session_id length (1)
                sid_len = payload[off]
                off += 1 + sid_len
                if off + 2 > len(payload):
                    return host
                # cipher_suites length (2)
                cs_len = (payload[off] << 8) | payload[off + 1]
                off += 2 + cs_len
                if off + 1 > len(payload):
                    return host
                # compression length (1)
                comp_len = payload[off]
                off += 1 + comp_len
                if off + 2 > len(payload):
                    return host
                # extensions length (2)
                ext_len = (payload[off] << 8) | payload[off + 1]
                off += 2
                end_ext = off + ext_len
                while off + 4 <= end_ext and off + 4 <= len(payload):
                    ext_type = (payload[off] << 8) | payload[off + 1]
                    ext_size = (payload[off + 2] << 8) | payload[off + 3]
                    off += 4
                    if ext_type == 0:  # server_name (SNI)
                        if ext_size >= 5 and off + ext_size <= len(payload):
                            # list length(2), type(1)=0x00, hostname length(2)
                            name_len = (payload[off + 3] << 8) | payload[off + 4]
                            if off + 5 + name_len <= len(payload) and 0 < name_len <= 253:
                                host = payload[off + 5 : off + 5 + name_len].decode("utf-8", errors="ignore").strip()
                                if host and re.match(r"^[\w.\-]+$", host):
                                    return host
                        break
                    off += ext_size
            return host

        # HTTP (port 80): extract Host header
        if dport == 80 and len(payload) > 10:
            try:
                text = payload.decode("utf-8", errors="ignore")
                # Host can be after \r\n or at start of request
                match = re.search(r"(?:^|\r?\n)Host:\s*([^\r\n]+)", text, re.IGNORECASE)
                if match:
                    host = match.group(1).strip()
                    if len(host) > 253:
                        host = host[:253]
                    return host
            except Exception:
                pass
    except Exception:
        pass
    return host


def _get_src_dst(packet):
    """Get source and destination IP from IPv4 or IPv6 layer. Returns (src_ip, dst_ip) strings."""
    src_ip, dst_ip = "", ""
    try:
        if packet.haslayer(IP):
            layer = packet.getlayer(IP)
            src_ip = str(getattr(layer, "src", "") or "")
            dst_ip = str(getattr(layer, "dst", "") or "")
        elif packet.haslayer(IPv6):
            layer = packet.getlayer(IPv6)
            src_ip = str(getattr(layer, "src", "") or "")
            dst_ip = str(getattr(layer, "dst", "") or "")
    except Exception:
        pass
    return (src_ip.strip()[:45], dst_ip.strip()[:45])


def process_packet(packet):
    global live_count
    # Support both IPv4 and IPv6
    if not packet.haslayer(IP) and not packet.haslayer(IPv6):
        return
    if model is None:
        return
    try:
        src_ip, dst_ip = _get_src_dst(packet)
        size = float(len(packet))
        duration = 1.0
        bytes_t = size
        proto = _proto_num(packet)
        host = _extract_host_from_packet(packet)
        if len(host) > 253:
            host = host[:253]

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
            host=host,
        )
        live_count += 1
    except Exception:
        pass  # avoid crashing the sniffer thread on DB/model errors


def start_sniffing(iface=None):
    """Capture live traffic. iface=None uses default interface. Requires root or CAP_NET_RAW on Linux."""
    if model is None:
        return
    try:
        sniff(prn=process_packet, store=False, iface=iface)
    except Exception as e:
        import sys
        print("[CyberGuard] Sniffer failed (run with sudo for live capture):", e, file=sys.stderr)


def get_live_count():
    """Return the number of packets processed since sniffing started."""
    return live_count
