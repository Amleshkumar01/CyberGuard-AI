import re
import time
from dataclasses import dataclass
from typing import Callable, Optional

from scapy.all import DNS, DNSQR, IP, IPv6, Raw, TCP, UDP, sniff


@dataclass
class PacketEvent:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    protocol_name: str
    size: int
    timestamp: float
    syn: int = 0
    ack: int = 0
    rst: int = 0
    fin: int = 0
    psh: int = 0
    urg: int = 0
    host: str = ""


class PacketSniffer:
    """Captures packets and emits normalized PacketEvent objects."""

    def __init__(self, on_packet: Callable[[PacketEvent], None], iface: Optional[str] = None):
        self.on_packet = on_packet
        self.iface = iface

    def _extract_ip_ports(self, packet):
        src_ip = dst_ip = ""
        if IP in packet:
            src_ip = str(packet[IP].src)
            dst_ip = str(packet[IP].dst)
        elif IPv6 in packet:
            src_ip = str(packet[IPv6].src)
            dst_ip = str(packet[IPv6].dst)
        else:
            return None

        if TCP in packet:
            return src_ip, dst_ip, int(packet[TCP].sport), int(packet[TCP].dport), 6, "TCP"
        if UDP in packet:
            return src_ip, dst_ip, int(packet[UDP].sport), int(packet[UDP].dport), 17, "UDP"
        return None

    def _extract_host(self, packet) -> str:
        # DNS query host
        if DNS in packet and packet[DNS].qd and isinstance(packet[DNS].qd, DNSQR):
            qname = packet[DNS].qd.qname
            if qname:
                return bytes(qname).decode(errors="ignore").strip(".")

        if Raw not in packet:
            return ""

        payload = bytes(packet[Raw].load)

        # HTTP Host header
        if TCP in packet and packet[TCP].dport in (80, 8080):
            text = payload.decode("utf-8", errors="ignore")
            match = re.search(r"(?:^|\r?\n)Host:\s*([^\r\n]+)", text, flags=re.IGNORECASE)
            if match:
                return match.group(1).strip()[:253]

        # TLS ClientHello SNI parsing
        if TCP in packet and packet[TCP].dport == 443 and len(payload) > 47:
            try:
                if payload[0] != 0x16 or payload[5] != 0x01:
                    return ""
                off = 5 + 1 + 3 + 2 + 32
                sid_len = payload[off]
                off += 1 + sid_len
                cs_len = (payload[off] << 8) | payload[off + 1]
                off += 2 + cs_len
                comp_len = payload[off]
                off += 1 + comp_len
                ext_len = (payload[off] << 8) | payload[off + 1]
                off += 2
                end_ext = off + ext_len
                while off + 4 <= end_ext and off + 4 <= len(payload):
                    ext_type = (payload[off] << 8) | payload[off + 1]
                    ext_size = (payload[off + 2] << 8) | payload[off + 3]
                    off += 4
                    if ext_type == 0 and ext_size >= 5 and off + ext_size <= len(payload):
                        name_len = (payload[off + 3] << 8) | payload[off + 4]
                        if off + 5 + name_len <= len(payload):
                            return payload[off + 5 : off + 5 + name_len].decode(
                                "utf-8", errors="ignore"
                            )[:253]
                        break
                    off += ext_size
            except Exception:
                return ""
        return ""

    def _to_event(self, packet) -> Optional[PacketEvent]:
        parsed = self._extract_ip_ports(packet)
        if not parsed:
            return None
        src_ip, dst_ip, src_port, dst_port, proto, proto_name = parsed
        syn = ack = rst = fin = psh = urg = 0
        if TCP in packet:
            flags = packet[TCP].flags
            syn = 1 if flags & 0x02 else 0
            ack = 1 if flags & 0x10 else 0
            rst = 1 if flags & 0x04 else 0
            fin = 1 if flags & 0x01 else 0
            psh = 1 if flags & 0x08 else 0
            urg = 1 if flags & 0x20 else 0
        return PacketEvent(
            src_ip=src_ip[:45],
            dst_ip=dst_ip[:45],
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
            protocol_name=proto_name,
            size=len(packet),
            timestamp=time.time(),
            syn=syn,
            ack=ack,
            rst=rst,
            fin=fin,
            psh=psh,
            urg=urg,
            host=self._extract_host(packet),
        )

    def sniff_once(self, timeout: int = 1):
        def _on_packet(packet):
            event = self._to_event(packet)
            if event:
                self.on_packet(event)

        sniff(
            prn=_on_packet,
            store=False,
            timeout=timeout,
            iface=self.iface,
            filter="(ip or ip6) and (tcp or udp)",
        )

