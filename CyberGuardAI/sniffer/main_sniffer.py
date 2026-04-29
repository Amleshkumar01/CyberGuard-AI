"""
Standalone flow-based sniffer process.

Run from project root:
    sudo ../venv/bin/python sniffer/main_sniffer.py
"""

import os
import sys
import time

import django

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "CyberGuardAI.settings")
django.setup()

from detection.models import AttackLog
from sniffer.attack_intelligence import AttackIntelligence
from sniffer.alert_engine import AlertEngine
from sniffer.feature_engine import FeatureEngine
from sniffer.flow_builder import FlowBuilder
from sniffer.packet_sniffer import PacketSniffer
from sniffer.predictor import FlowPredictor


def run(iface=None, flow_timeout=10):
    model_path = os.path.join(BASE_DIR, "model", "attack_model.pkl")
    alarm_path = os.path.join(BASE_DIR, "model", "alarm.wav")
    predictor = FlowPredictor(model_path)
    feature_engine = FeatureEngine()
    intel = AttackIntelligence()
    alerter = AlertEngine(alarm_path=alarm_path)

    def on_flow_ready(flow: dict):
        features = feature_engine.compute(flow)
        result, _score = predictor.predict(features)
        attack_type, reason = intel.classify_attack_with_reason(features, result)
        soc_alert = alerter.should_trigger(features, result, attack_type)
        if soc_alert:
            alerter.trigger(
                src_ip=flow["src_ip"],
                dst_ip=flow["dst_ip"],
                attack_type=attack_type,
                reason=reason,
            )

        AttackLog.objects.create(
            src_ip=flow["src_ip"],
            dst_ip=flow["dst_ip"],
            src_port=flow["src_port"],
            dst_port=flow["dst_port"],
            protocol=float(flow["protocol"]),
            protocol_name=flow["protocol_name"],
            host=(flow.get("host") or "")[:253],
            result=result,
            attack_type=attack_type,
            alert_reason=reason[:255],
            soc_alert=soc_alert,
            total_packets=int(features["total_packets"]),
            total_bytes=int(features["total_bytes"]),
            flow_duration=float(features["flow_duration"]),
            packets_per_second=float(features["packets_per_second"]),
            bytes_per_second=float(features["bytes_per_second"]),
            avg_packet_size=float(features["avg_packet_size"]),
            min_packet_size=float(features["min_packet_size"]),
            max_packet_size=float(features["max_packet_size"]),
            std_packet_size=float(features["std_packet_size"]),
            syn_count=int(features["syn_count"]),
            ack_count=int(features["ack_count"]),
            rst_count=int(features["rst_count"]),
            fin_count=int(features["fin_count"]),
            psh_count=int(features["psh_count"]),
            urg_count=int(features["urg_count"]),
            unique_dst_ports=int(features["unique_dst_ports"]),
            inter_arrival_time_avg=float(features["inter_arrival_time_avg"]),
            inter_arrival_time_std=float(features["inter_arrival_time_std"]),
            # Legacy fields for compatibility
            packet_size=float(features["avg_packet_size"]),
            bytes_transferred=float(features["total_bytes"]),
        )

    flow_builder = FlowBuilder(flow_timeout=flow_timeout, on_flow_ready=on_flow_ready)
    sniffer = PacketSniffer(on_packet=flow_builder.add_packet, iface=iface)

    print("[CyberGuard] Flow sniffer started. Press Ctrl+C to stop.")
    while True:
        sniffer.sniff_once(timeout=1)
        flow_builder.flush_expired(time.time())


if __name__ == "__main__":
    try:
        interface = sys.argv[1] if len(sys.argv) > 1 else None
        run(iface=interface, flow_timeout=10)
    except KeyboardInterrupt:
        print("\n[CyberGuard] Stopped.")

