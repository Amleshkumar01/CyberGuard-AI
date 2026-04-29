import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Callable, Dict, Tuple

from .packet_sniffer import PacketEvent


FlowKey = Tuple[str, str, int, int, int]


@dataclass
class FlowState:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    protocol_name: str
    start_time: float
    last_seen: float
    packet_sizes: list = field(default_factory=list)
    packet_times: list = field(default_factory=list)
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    psh_count: int = 0
    urg_count: int = 0
    host_counter: Counter = field(default_factory=Counter)


class FlowBuilder:
    """Groups packets into 5-tuple flows and emits completed flows on timeout."""

    def __init__(self, flow_timeout: int, on_flow_ready: Callable[[dict], None]):
        self.flow_timeout = flow_timeout
        self.on_flow_ready = on_flow_ready
        self.flows: Dict[FlowKey, FlowState] = {}
        self.peer_ports = defaultdict(set)  # (src_ip, dst_ip, protocol) -> dst_ports seen

    def _flow_key(self, p: PacketEvent) -> FlowKey:
        return (p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.protocol)

    def add_packet(self, p: PacketEvent):
        now = p.timestamp
        key = self._flow_key(p)
        peer_key = (p.src_ip, p.dst_ip, p.protocol)
        self.peer_ports[peer_key].add(p.dst_port)

        if key not in self.flows:
            self.flows[key] = FlowState(
                src_ip=p.src_ip,
                dst_ip=p.dst_ip,
                src_port=p.src_port,
                dst_port=p.dst_port,
                protocol=p.protocol,
                protocol_name=p.protocol_name,
                start_time=now,
                last_seen=now,
            )

        f = self.flows[key]
        f.last_seen = now
        f.packet_sizes.append(p.size)
        f.packet_times.append(now)
        f.syn_count += p.syn
        f.ack_count += p.ack
        f.rst_count += p.rst
        f.fin_count += p.fin
        f.psh_count += p.psh
        f.urg_count += p.urg
        if p.host:
            f.host_counter[p.host] += 1

    def _build_flow_record(self, key: FlowKey, f: FlowState) -> dict:
        peer_key = (f.src_ip, f.dst_ip, f.protocol)
        dominant_host = f.host_counter.most_common(1)[0][0] if f.host_counter else ""
        return {
            "key": key,
            "src_ip": f.src_ip,
            "dst_ip": f.dst_ip,
            "src_port": f.src_port,
            "dst_port": f.dst_port,
            "protocol": f.protocol,
            "protocol_name": f.protocol_name,
            "start_time": f.start_time,
            "end_time": f.last_seen,
            "packet_sizes": list(f.packet_sizes),
            "packet_times": list(f.packet_times),
            "syn_count": f.syn_count,
            "ack_count": f.ack_count,
            "rst_count": f.rst_count,
            "fin_count": f.fin_count,
            "psh_count": f.psh_count,
            "urg_count": f.urg_count,
            "unique_dst_ports": len(self.peer_ports[peer_key]),
            "host": dominant_host,
        }

    def flush_expired(self, now: float | None = None):
        now = now or time.time()
        expired = [
            (key, flow)
            for key, flow in self.flows.items()
            if (now - flow.last_seen) >= self.flow_timeout
        ]
        for key, flow in expired:
            self.on_flow_ready(self._build_flow_record(key, flow))
            del self.flows[key]

    def flush_all(self):
        for key, flow in list(self.flows.items()):
            self.on_flow_ready(self._build_flow_record(key, flow))
            del self.flows[key]

