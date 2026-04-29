from django.urls import path
from .views import attack_timeline, home, latest_soc_alert, live_flows, soc_summary

urlpatterns = [
    path("", home),
    path("api/summary/", soc_summary),
    path("api/timeline/", attack_timeline),
    path("api/live-flows/", live_flows),
    path("api/latest-alert/", latest_soc_alert),
]
