# CyberGuard AI - Working Guide

This file is a quick practical guide to run the project end-to-end.

start project 
1st - Run the django - ^C(venv) amlesh@Amlesh:~/Desktop/My project /CyberGuard AI$ ./venv/bin/python CyberGuardAI/manage.py runserver
2nd - Run the server 8080 - python3 -m http.server 8080
3rd - Run the sniffer - sudo ../venv/bin/python sniffer/simple_rate_sniffer.py wlo1

---

## 1) Project Path

```bash
cd "/home/amlesh/Desktop/My project /CyberGuard AI/CyberGuardAI"
```

---

## 2) Install/Check Dependencies

```bash
../venv/bin/python -m pip install django scapy scikit-learn joblib pandas
```

---

## 3) Apply Database Migrations

```bash
../venv/bin/python manage.py migrate
```

---

## 4) Start Django Dashboard (Terminal 1)

```bash
cd "/home/amlesh/Desktop/My project /CyberGuard AI/CyberGuardAI"
../venv/bin/python manage.py runserver
```

Open:

`http://127.0.0.1:8000`

---

## 5) Start Flow Sniffer (Terminal 2)

```bash
cd "/home/amlesh/Desktop/My project /CyberGuard AI/CyberGuardAI"
sudo ../venv/bin/python sniffer/main_sniffer.py
```

Optional (specific interface):

```bash
sudo ../venv/bin/python sniffer/main_sniffer.py eth0
```

Note:
- `sudo` required for live packet capture.
- Keep this terminal running.

---

## 6) Generate Traffic / Attack Demo

From attacker/test machine (authorized lab only):

### Port scan
```bash
nmap -sS -p 1-1000 <DEFENDER_IP>
```

### Ping flood
```bash
sudo ping -f <DEFENDER_IP>
```

### SYN flood
```bash
sudo hping3 -S --flood -p 80 <DEFENDER_IP>
```

---

## 7) What You Should See

### In Sniffer Terminal
- SOC emergency alert message
- Attacker IP
- Attack type
- Reason
- Alarm sound (`model/alarm.wav` if present)

### In Dashboard
- Total flows increasing
- Attack count increasing
- Red SOC alert banner
- Top attacker IPs update
- Most targeted ports update
- Live flow table with:
  - source IP
  - destination IP
  - host/domain
  - protocol
  - attack type
  - result

---

## 8) APIs (for quick check)

- `GET /api/summary/`
- `GET /api/timeline/`
- `GET /api/live-flows/`
- `GET /api/latest-alert/`

Example:

```bash
curl http://127.0.0.1:8000/api/summary/
```

---

## 9) Common Fixes

### Error: model expects 4 features / 24 features mismatch
- Current project handles backward compatibility in predictor.
- For best results, train flow model:

```bash
../venv/bin/python model/train_flow_model.py --data /path/to/flow_dataset.csv --label-col label
```

### No traffic in dashboard
- Ensure sniffer terminal is running with `sudo`.
- Try interface explicitly (`eth0`, `wlan0`).
- Generate traffic by browsing, pinging, or scan test.

### `ModuleNotFoundError` under sudo
- Always run with venv python:
  - `sudo ../venv/bin/python ...`

---

## 10) Stop System

- In both terminals, press `Ctrl + C`.

---

## One-line Run Summary

1. `manage.py runserver` (terminal 1)  
2. `sudo ../venv/bin/python sniffer/main_sniffer.py` (terminal 2)  
3. Run attack simulation (nmap/ping flood/hping3)  
4. Observe SOC alerts in terminal + dashboard

