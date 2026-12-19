# CyberGuard-AI

AI-powered cybersecurity project built with Python.

CyberGuard-AI is a flow-based Network Intrusion Detection System (NIDS) for education and controlled lab use. It captures packets, groups them into flows, computes flow features, predicts normal or suspicious activity with a machine-learning model, stores results in a Django database, and presents them on a SOC-style dashboard.

## How It Works

`Packets -> Flow Builder -> Feature Engine -> ML Predictor -> Attack Intelligence -> Django Database -> SOC Dashboard`

- **Packets (Scapy):** captures IPv4/IPv6 TCP/UDP traffic
- **Flow Builder:** groups packets by the standard 5-tuple
- **Feature Engine:** computes flow-level statistics
- **ML Predictor:** classifies flows using a trained model
- **Dashboard:** shows live traffic, alerts, and threat counters

## Features

- Live dashboard with traffic charts and threat counters
- Detection modules for port scans, brute-force attempts, and suspicious DNS activity
- Alert engine, blocklist management, and CSV export
- Simulation tools for testing detection in a controlled lab

## Tech Stack

- Python
- Django
- Scapy
- scikit-learn
- HTML, CSS, and JavaScript

## How to Run

```bash
python -m venv venv
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

Then open http://127.0.0.1:8000 in your browser. Packet capture may require administrator/root privileges depending on your operating system. Only test detection features on systems and networks you own or have permission to test.

## Author

Amlesh Kumar — https://github.com/Amleshkumar01
