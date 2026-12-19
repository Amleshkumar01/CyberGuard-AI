# CyberGuard-AI

AI-powered cybersecurity project built with Python.

CyberGuard-AI is a defensive cybersecurity learning project that monitors network traffic, detects suspicious patterns, and visualizes activity on a live dashboard. It is designed for education and controlled lab use only.

## Features

- Live dashboard with traffic charts and threat counters
- Packet capture and traffic monitoring with Scapy
- Detection modules for port scans, brute-force attempts, and suspicious DNS activity
- Machine-learning traffic classification with a trained model
- Alert engine, blocklist management, and CSV export
- Separate simulation tools for testing detection in a controlled lab

## Tech Stack

- Python
- Flask
- Scapy
- scikit-learn
- HTML, CSS, and JavaScript

## How to Run

```bash
cd CyberGuardAI
python -m venv venv
pip install -r requirements.txt
python app.py
```

Then open http://127.0.0.1:5000 in your browser. Packet capture may require administrator/root privileges depending on your operating system. Only test detection features on systems and networks you own or have permission to test.

## Author

Amlesh Kumar — https://github.com/Amleshkumar01
