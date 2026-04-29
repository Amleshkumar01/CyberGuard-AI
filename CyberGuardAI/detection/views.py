from datetime import timedelta

from django.db.models import Count
from django.db.models.functions import TruncMinute
from django.http import JsonResponse
from django.shortcuts import render
from django.utils import timezone

from .models import AttackLog

SERVER_START_TIME = timezone.now()


def home(request):
    return render(request, "home.html")


def soc_summary(request):
    qs = AttackLog.objects.filter(time__gte=SERVER_START_TIME)
    total_flows = qs.count()
    attack_count = qs.filter(result="attack").count()
    normal_count = qs.filter(result="normal").count()

    top_attackers = list(
        qs.filter(result="attack")
        .exclude(src_ip="")
        .values("src_ip")
        .annotate(count=Count("id"))
        .order_by("-count")[:5]
    )
    most_targeted_ports = list(
        qs.exclude(dst_port=0)
        .values("dst_port")
        .annotate(count=Count("id"))
        .order_by("-count")[:5]
    )
    return JsonResponse(
        {
            "total_flows": total_flows,
            "attack": attack_count,
            "normal": normal_count,
            "top_attackers": top_attackers,
            "most_targeted_ports": most_targeted_ports,
            "since": SERVER_START_TIME.strftime("%Y-%m-%d %H:%M:%S"),
        }
    )


def attack_timeline(request):
    since = max(SERVER_START_TIME, timezone.now() - timedelta(hours=1))
    rows = (
        AttackLog.objects.filter(time__gte=since, result="attack")
        .annotate(bucket=TruncMinute("time"))
        .values("bucket")
        .annotate(count=Count("id"))
        .order_by("bucket")
    )
    data = [{"time": r["bucket"].strftime("%H:%M"), "count": r["count"]} for r in rows]
    return JsonResponse(data, safe=False)


def live_flows(request):
    logs = (
        AttackLog.objects.filter(time__gte=SERVER_START_TIME).order_by("-id")
        .values(
            "src_ip",
            "dst_ip",
            "host",
            "src_port",
            "dst_port",
            "protocol_name",
            "attack_type",
            "alert_reason",
            "soc_alert",
            "result",
            "total_packets",
            "total_bytes",
            "flow_duration",
        )[:50]
    )
    return JsonResponse(list(logs), safe=False)


def latest_soc_alert(request):
    # Show SOC alert as "active" only for a short recent window.
    active_window = timezone.now() - timedelta(seconds=30)
    row = (
        AttackLog.objects.filter(soc_alert=True, time__gte=active_window)
        .order_by("-id")
        .values(
            "id",
            "src_ip",
            "dst_ip",
            "attack_type",
            "alert_reason",
            "time",
        )
        .first()
    )
    if not row:
        return JsonResponse({"active": False})
    return JsonResponse(
        {
            "active": True,
            "id": row["id"],
            "src_ip": row["src_ip"],
            "dst_ip": row["dst_ip"],
            "attack_type": row["attack_type"],
            "reason": row["alert_reason"],
            "time": row["time"].strftime("%Y-%m-%d %H:%M:%S"),
        }
    )

