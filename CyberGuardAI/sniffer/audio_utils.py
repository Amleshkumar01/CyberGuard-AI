from __future__ import annotations

import math
import os
import subprocess
import wave


def _ensure_alarm_wav(path: str) -> str:
    """
    Ensure a short alarm wav exists at `path`.
    Generates a loud-ish 2-tone beep pattern if missing.
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.isfile(path):
        return path

    sample_rate = 44100
    duration_s = 1.2
    n = int(sample_rate * duration_s)

    # Two alternating tones
    f1 = 880.0
    f2 = 660.0
    amp = 0.85

    frames = bytearray()
    for i in range(n):
        t = i / sample_rate
        freq = f1 if int(t * 6) % 2 == 0 else f2  # toggle ~6 times/sec
        sample = amp * math.sin(2 * math.pi * freq * t)
        val = int(max(-1.0, min(1.0, sample)) * 32767)
        frames += val.to_bytes(2, byteorder="little", signed=True)

    with wave.open(path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(frames)

    return path


def _sudo_user_prefix() -> list[str]:
    """
    If process is running under sudo, return a prefix that executes commands
    as the original desktop user so audio works (PulseAudio/pipewire).
    """
    sudo_user = os.environ.get("SUDO_USER")
    if not sudo_user:
        return []
    # Use sudo -u <user> with proper runtime dir for pulseaudio/pipewire
    try:
        import pwd

        uid = pwd.getpwnam(sudo_user).pw_uid
        env = f"XDG_RUNTIME_DIR=/run/user/{uid}"
        return ["sudo", "-u", sudo_user, "env", env]
    except Exception:
        return ["sudo", "-u", sudo_user]


def play_alarm(alarm_path: str) -> bool:
    """
    Best-effort audio play. Returns True if a player was started.
    Tries: canberra-gtk-play (built-in), aplay.
    """
    try:
        alarm_path = _ensure_alarm_wav(alarm_path)
    except Exception:
        alarm_path = ""

    prefix = _sudo_user_prefix()

    # Prefer desktop event sound (often works even when pulseaudio/pipewire is weird)
    for cmd in (
        ["canberra-gtk-play", "-i", "alarm-clock-elapsed"],
        ["canberra-gtk-play", "-i", "dialog-warning"],
    ):
        try:
            subprocess.Popen(prefix + cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except FileNotFoundError:
            break
        except Exception:
            pass

    if alarm_path:
        try:
            subprocess.Popen(prefix + ["aplay", alarm_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except Exception:
            pass

    # Terminal bell fallback
    print("\a" * 5, end="", flush=True)
    return False

