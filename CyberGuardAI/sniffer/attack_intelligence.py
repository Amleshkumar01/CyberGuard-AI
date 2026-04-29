class AttackIntelligence:
    """Rule-based attack type mapping for SOC-friendly context."""

    def classify_attack_type(self, features: dict, model_label: str) -> str:
        attack_type, _reason = self.classify_attack_with_reason(features, model_label)
        return attack_type

    def classify_attack_with_reason(self, features: dict, model_label: str) -> tuple[str, str]:
        unique_dst_ports = features.get("unique_dst_ports", 0.0)
        pps = features.get("packets_per_second", 0.0)
        syn_count = features.get("syn_count", 0.0)
        ack_count = features.get("ack_count", 0.0)
        total_packets = features.get("total_packets", 0.0)

        if unique_dst_ports >= 8 and total_packets >= 12:
            return "Port Scan", f"High destination port spread detected (unique_dst_ports={unique_dst_ports:.0f})."
        if pps >= 250:
            return "DDoS", f"Abnormally high packet rate detected ({pps:.2f} packets/sec)."
        if syn_count >= 20 and ack_count <= max(1, syn_count * 0.2):
            return "SYN Flood", (
                f"Excessive SYN packets with low ACK ratio (SYN={syn_count:.0f}, ACK={ack_count:.0f})."
            )
        if model_label == "attack":
            return "Suspicious Attack", "ML model marked this flow as attack."
        return "Normal", "Traffic pattern is within normal profile."

