# CyberGuard AI - Flow-Based AI Network Intrusion Detection System

CyberGuard AI is a **flow-based NIDS** (Network Intrusion Detection System) inspired by industry tools like Zeek/Suricata.

It captures packets, groups them into flows, computes flow features, predicts Attack/Normal using ML, classifies attack type, stores results in Django DB, and shows a SOC-style dashboard.

---

## 1) How It Works

Pipeline:

`Packets -> Flow Builder -> Feature Engine -> ML Predictor -> Attack Intelligence -> Django DB -> SOC Dashboard`

- **Packets (Scapy):** Capture IPv4/IPv6 TCP/UDP traffic.
- **Flow Builder:** Group packets by 5-tuple `(src_ip, dst_ip, src_port, dst_port, protocol)` with 10-second timeout.
- **Feature Engine:** Compute 20+ flow features (pps, bytes/sec, syn/ack/rst counts, IAT stats, etc.).
- **ML Predictor:** Load `model/attack_model.pkl` and predict `attack` or `normal`.
- **Attack Intelligence:** Tag attack type (`Port Scan`, `DDoS`, `SYN Flood`, `Suspicious Attack`, `Normal`).
- **Alert Engine (SOC):** On real attack condition, trigger loud alarm + console emergency alert + dashboard red alert.
- **Dashboard:** Show total flows, attack stats, top attacker IPs, targeted ports, attack timeline, and live flow table.

---

## 2) Project Structure

```
CyberGuardAI/
├── manage.py
├── CyberGuardAI/
│   ├── settings.py
│   └── urls.py
├── detection/
│   ├── models.py
│   ├── views.py
│   ├── urls.py
│   └── migrations/
├── sniffer/
│   ├── packet_sniffer.py
│   ├── flow_builder.py
│   ├── feature_engine.py
│   ├── predictor.py
│   ├── attack_intelligence.py
│   └── main_sniffer.py
├── model/
│   ├── attack_model.pkl
│   └── train_flow_model.py
├── templates/
│   └── home.html
├── README.md
├── PROJECT_REPORT.md
└── DEMO_GUIDE_FOR_SIR.md
```

---

## 3) Prerequisites

- Python 3.10+
- pip + virtualenv
- Linux recommended for live capture

---

## 4) Setup

From project root:

```bash
cd "/home/amlesh/Desktop/My project /CyberGuard AI/CyberGuardAI"
```

Create and activate virtualenv (if needed):

```bash
python3 -m venv ../venv
source ../venv/bin/activate
```

Install dependencies:

```bash
pip install django scapy scikit-learn joblib pandas
```

Run migrations:

```bash
../venv/bin/python manage.py migrate
```

---

## 5) How to Start (Correct Order)

### Terminal 1: Start Django dashboard

```bash
cd "/home/amlesh/Desktop/My project /CyberGuard AI/CyberGuardAI"
../venv/bin/python manage.py runserver
```

Open dashboard at:

`http://127.0.0.1:8000`

### Terminal 2: Start standalone flow sniffer

```bash
cd "/home/amlesh/Desktop/My project /CyberGuard AI/CyberGuardAI"
sudo ../venv/bin/python sniffer/main_sniffer.py
```

Optional interface:

```bash
sudo ../venv/bin/python sniffer/main_sniffer.py eth0
```

> Important: Sniffer is standalone by design (industry style). It is **not** started inside Django app.

---

## 6) SOC Dashboard APIs

- `GET /api/summary/`
  - total flows, attack/normal counts, top attacker IPs, most targeted ports
- `GET /api/timeline/`
  - attack timeline (last 1 hour, minute buckets)
- `GET /api/live-flows/`
  - live flow table data:
    `src_ip, dst_ip, host, src_port, dst_port, protocol_name, attack_type, result, total_packets, total_bytes, flow_duration`
- `GET /api/latest-alert/`
  - latest SOC emergency alert payload for red banner

---

## 6.1) Alert Engine (SOC Emergency Alerting)

Alert module: `sniffer/alert_engine.py`

When condition matches, system instantly:

- plays alarm sound (`model/alarm.wav` if present; else terminal bell fallback)
- prints console emergency alert with attacker IP, attack type, reason
- stores alert state in DB (`soc_alert=true`, `alert_reason`)
- shows red alert banner on dashboard

### Trigger condition (to reduce false alarms)

- `packets_per_second > 50`
- `unique_dst_ports > 20`
- ML result must be `attack`

### Alarm sound setup

Optional: place custom WAV file here:

`CyberGuardAI/model/alarm.wav`

If file missing, system still works and uses fallback bell.

---

## 7) ML Model Notes

### Current behavior

- If `attack_model.pkl` is old (4-feature model), predictor runs in compatibility mode.
- For true flow-based production behavior, use a flow-trained model (24 features).

### Train flow model

```bash
cd "/home/amlesh/Desktop/My project /CyberGuard AI/CyberGuardAI"
../venv/bin/python model/train_flow_model.py --data /path/to/flow_dataset.csv --label-col label
```

Output:

- `model/attack_model.pkl`

---

## 8) Real Demo Commands (Authorized Lab Only)

Run from attacker/test host:

### Nmap Port Scan

```bash
nmap -sS -p 1-1000 <TARGET_IP>
```

### Ping Flood (DDoS simulation)

```bash
sudo ping -f <TARGET_IP>
```

### SYN Flood

```bash
sudo hping3 -S --flood -p 80 <TARGET_IP>
```

Dashboard should show:

- attacker IP in top attackers/live table
- attack type (Port Scan / DDoS / SYN Flood)
- attack count and timeline increase

---

## 9) Troubleshooting

### Error: `ValueError: X has 24 features, but model expects 4`

- Cause: old packet model file.
- Status: fixed with compatibility logic in `sniffer/predictor.py`.
- Recommendation: train and use new flow model for best results.

### No traffic visible

- Ensure sniffer is running with `sudo`.
- Check network interface argument (`eth0`, `wlan0`, etc.).
- Generate traffic (browse websites, ping target, run test scans).

### `ModuleNotFoundError` when using sudo

- Always run with venv interpreter:
  - `sudo ../venv/bin/python ...`

---

## 10) Important Files for Presentation

- `README.md` - setup and run instructions
- `PROJECT_REPORT.md` - architecture and implementation report
- `DEMO_GUIDE_FOR_SIR.md` - viva/demo speaking script and demo steps

---

## 11) License

Educational / academic use.
