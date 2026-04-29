from django.apps import AppConfig


class DetectionConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "detection"

    def ready(self):
        # Flow sniffer must run as a standalone process:
        #   sudo ../venv/bin/python sniffer/main_sniffer.py
        return
