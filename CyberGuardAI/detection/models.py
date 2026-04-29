from django.db import models


class AttackLog(models.Model):
    # Core flow identity
    src_ip = models.CharField(max_length=45, blank=True, default="")
    dst_ip = models.CharField(max_length=45, blank=True, default="")
    src_port = models.PositiveIntegerField(default=0)
    dst_port = models.PositiveIntegerField(default=0)
    protocol = models.FloatField(default=0.0)
    protocol_name = models.CharField(max_length=10, blank=True, default="")
    host = models.CharField(max_length=253, blank=True, default="")
    result = models.CharField(max_length=20, default="normal")
    attack_type = models.CharField(max_length=40, default="Normal")
    alert_reason = models.CharField(max_length=255, blank=True, default="")
    soc_alert = models.BooleanField(default=False)

    # Flow-level features
    total_packets = models.PositiveIntegerField(default=0)
    total_bytes = models.PositiveBigIntegerField(default=0)
    flow_duration = models.FloatField(default=0.0)
    packets_per_second = models.FloatField(default=0.0)
    bytes_per_second = models.FloatField(default=0.0)
    avg_packet_size = models.FloatField(default=0.0)
    min_packet_size = models.FloatField(default=0.0)
    max_packet_size = models.FloatField(default=0.0)
    std_packet_size = models.FloatField(default=0.0)
    syn_count = models.PositiveIntegerField(default=0)
    ack_count = models.PositiveIntegerField(default=0)
    rst_count = models.PositiveIntegerField(default=0)
    fin_count = models.PositiveIntegerField(default=0)
    psh_count = models.PositiveIntegerField(default=0)
    urg_count = models.PositiveIntegerField(default=0)
    unique_dst_ports = models.PositiveIntegerField(default=0)
    inter_arrival_time_avg = models.FloatField(default=0.0)
    inter_arrival_time_std = models.FloatField(default=0.0)

    # Backward-compatible legacy fields
    packet_size = models.FloatField(default=0.0)
    bytes_transferred = models.FloatField(default=0.0)
    time = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} [{self.result}]"