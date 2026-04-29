from statistics import mean, pstdev


class FeatureEngine:
    """Computes flow-level features for ML prediction."""

    FEATURE_ORDER = [
        "total_packets",
        "total_bytes",
        "flow_duration",
        "packets_per_second",
        "bytes_per_second",
        "avg_packet_size",
        "min_packet_size",
        "max_packet_size",
        "std_packet_size",
        "syn_count",
        "ack_count",
        "rst_count",
        "fin_count",
        "psh_count",
        "urg_count",
        "syn_ack_ratio",
        "unique_dst_ports",
        "inter_arrival_time_avg",
        "inter_arrival_time_std",
        "inter_arrival_time_min",
        "inter_arrival_time_max",
        "protocol",
        "src_port",
        "dst_port",
    ]

    def compute(self, flow: dict) -> dict:
        packet_sizes = flow.get("packet_sizes", [])
        packet_times = sorted(flow.get("packet_times", []))
        total_packets = len(packet_sizes)
        total_bytes = sum(packet_sizes)
        flow_duration = max(0.0, float(flow.get("end_time", 0) - flow.get("start_time", 0)))
        flow_duration = flow_duration if flow_duration > 0 else 1e-6

        iats = []
        if len(packet_times) > 1:
            iats = [packet_times[i] - packet_times[i - 1] for i in range(1, len(packet_times))]

        syn_count = int(flow.get("syn_count", 0))
        ack_count = int(flow.get("ack_count", 0))

        features = {
            "total_packets": float(total_packets),
            "total_bytes": float(total_bytes),
            "flow_duration": float(flow_duration),
            "packets_per_second": float(total_packets / flow_duration),
            "bytes_per_second": float(total_bytes / flow_duration),
            "avg_packet_size": float(mean(packet_sizes)) if packet_sizes else 0.0,
            "min_packet_size": float(min(packet_sizes)) if packet_sizes else 0.0,
            "max_packet_size": float(max(packet_sizes)) if packet_sizes else 0.0,
            "std_packet_size": float(pstdev(packet_sizes)) if len(packet_sizes) > 1 else 0.0,
            "syn_count": float(syn_count),
            "ack_count": float(ack_count),
            "rst_count": float(flow.get("rst_count", 0)),
            "fin_count": float(flow.get("fin_count", 0)),
            "psh_count": float(flow.get("psh_count", 0)),
            "urg_count": float(flow.get("urg_count", 0)),
            "syn_ack_ratio": float(syn_count / max(1, ack_count)),
            "unique_dst_ports": float(flow.get("unique_dst_ports", 0)),
            "inter_arrival_time_avg": float(mean(iats)) if iats else 0.0,
            "inter_arrival_time_std": float(pstdev(iats)) if len(iats) > 1 else 0.0,
            "inter_arrival_time_min": float(min(iats)) if iats else 0.0,
            "inter_arrival_time_max": float(max(iats)) if iats else 0.0,
            "protocol": float(flow.get("protocol", 0)),
            "src_port": float(flow.get("src_port", 0)),
            "dst_port": float(flow.get("dst_port", 0)),
        }
        return features

