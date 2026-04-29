import os
import time
from datetime import datetime

from .audio_utils import play_alarm as play_alarm_any


class AlertEngine:
    """
    SOC-style alerting engine:
    - loud alarm sound
    - console alert with attacker IP, type, reason
    """

    def __init__(self, alarm_path: str | None = None):
        self.alarm_path = alarm_path
        self._last_trigger_ts = 0.0

    def should_trigger(self, features: dict, result: str, attack_type: str) -> bool:
        # Never raise SOC emergency for non-attack label.
        if result != "attack":
            return False

        pps = float(features.get("packets_per_second", 0.0))
        unique_ports = float(features.get("unique_dst_ports", 0.0))
        syn_count = float(features.get("syn_count", 0.0))
        ack_count = float(features.get("ack_count", 0.0))
        total_packets = float(features.get("total_packets", 0.0))

        # Core threshold requested by user (strict SOC escalation)
        strict_rule = (result == "attack") and (pps > 50.0) and (unique_ports > 20.0)

        # Heuristic-based practical triggers with stronger thresholds (reduce false positives)
        port_scan_rule = attack_type == "Port Scan" and unique_ports >= 20.0 and total_packets >= 30.0
        ddos_rule = attack_type == "DDoS" and pps >= 300.0 and total_packets >= 80.0
        syn_flood_rule = attack_type == "SYN Flood" and syn_count >= 20.0 and ack_count <= max(2.0, syn_count * 0.2)
        suspicious_high_rate = pps >= 500.0 and total_packets >= 100.0

        decision = strict_rule or port_scan_rule or ddos_rule or syn_flood_rule or suspicious_high_rate
        if not decision:
            return False

        # Cooldown to avoid audio spam while still staying "real-time"
        now = time.time()
        if now - self._last_trigger_ts < 3.0:
            return False
        self._last_trigger_ts = now
        return True

    def _play_alarm(self):
        if self.alarm_path:
            play_alarm_any(self.alarm_path)
        else:
            print("\a" * 5, end="", flush=True)

    def trigger(self, src_ip: str, dst_ip: str, attack_type: str, reason: str):
        ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        self._play_alarm()
        print("=" * 92)
        print("SOC ALERT: EMERGENCY INTRUSION DETECTED")
        print(f"Time        : {ts}")
        print(f"Attacker IP : {src_ip}")
        print(f"Target IP   : {dst_ip}")
        print(f"Attack Type : {attack_type}")
        print(f"Reason      : {reason}")
        print("=" * 92)

