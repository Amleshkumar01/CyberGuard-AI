# CyberGuard-AI

AI-powered cybersecurity project built with Python.

CyberGuard-AI is a flow-based Network Intrusion Detection System (NIDS) for education and controlled lab use. It captures packets, groups them into flows, computes flow features, predicts normal or suspicious activity with a machine-learning model, stores results in a Django database, and presents them on a SOC-style dashboard.

## Features

- Live dashboard with traffic charts and threat counters
- Packet capture and traffic monitoring with Scapy
- Detection modules for port scans, brute-force attempts, and suspicious DNS activity
- Machine-learning traffic classification with a trained model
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
cd CyberGuardAI
python -m venv venv
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

Then open http://127.0.0.1:8000 in your browser. Packet capture may require administrator/root privileges depending on your operating system. Only test detection features on systems and networks you own or have permission to test.

## Author

Amlesh Kumar — https://github.com/Amleshkumar01
