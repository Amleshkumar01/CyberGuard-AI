# AI-Based Cyber Attack Detection System (Industry Level)

**Project Title:** CyberGuard AI — Real-Time Network Intrusion Detection Using Machine Learning  
**Category:** AI-Based Cyber Attack Detection System (Industry Level)

---

## 1. Abstract

CyberGuard AI is an **industry-level Network Intrusion Detection System (NIDS)** that uses **Artificial Intelligence (AI) and Machine Learning (ML)** to detect malicious network traffic in real time. The system captures live packets from the network, extracts features such as packet size, flow duration, bytes transferred, and protocol, and uses a pre-trained ML model to classify each flow as **Normal** or **Attack**. Results are displayed on a real-time dashboard with source IP, destination IP, website/host information, and attack statistics. The project demonstrates end-to-end pipeline: packet capture → feature extraction → ML classification → logging → visualization, suitable for deployment in enterprise or educational environments.

---

## 2. Introduction

### 2.1 Background

Network security is critical for organizations. Intrusion Detection Systems (IDS) monitor network traffic to identify suspicious or malicious activity. Traditional rule-based IDS can miss novel attacks. **AI-based IDS** use Machine Learning to learn patterns from data and can generalize better to new threats.

### 2.2 Problem Statement

To build a **real-time, AI-based cyber attack detection system** that:

- Captures live network traffic
- Classifies each packet/flow as **Attack** or **Normal** using an ML model
- Shows clear, actionable information (source IP, destination IP, website) on a dashboard
- Works at a level suitable for **industry demonstration and deployment**

### 2.3 Solution Overview

CyberGuard AI combines:

1. **Packet capture** (Scapy) — Live capture of IPv4/IPv6, TCP/UDP/ICMP traffic  
2. **Feature extraction** — Packet size, duration, bytes, protocol  
3. **ML classification** — Pre-trained model (e.g. scikit-learn) predicts Attack/Normal  
4. **Storage** — Django ORM + SQLite (or other DB) for logs  
5. **Dashboard** — Real-time stats, packet table (Source IP, Destination IP, Website), and charts  

---

## 3. Objectives

- To design and implement a **real-time** NIDS using AI/ML.  
- To capture **live network traffic** and extract relevant features.  
- To **classify** traffic as Normal or Attack using a trained ML model.  
- To display **Source IP, Destination IP, and Website/Host** for each packet where possible.  
- To provide an **industry-level** dashboard for monitoring and presentation.  
- To support **demo mode** for presentation when live capture is not available.  

---

## 4. System Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         CyberGuard AI — High-Level Flow                   │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│   [Network] → [Packet Capture (Scapy)] → [Feature Extraction]             │
│                     ↓                            ↓                       │
│              [IPv4/IPv6, TCP/UDP]         [size, duration, bytes,       │
│              [Source/Dest IP, Host]         protocol]                     │
│                     ↓                            ↓                       │
│              [Database (AttackLog)] ← [ML Model (Attack/Normal)]         │
│                     ↓                                                     │
│              [Dashboard API] → [Browser UI: Table, Chart, Stats]         │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```

### 4.1 Components

| Component           | Role                                                                 |
|--------------------|----------------------------------------------------------------------|
| **Sniffer**        | Captures packets (Scapy), extracts IPs, host (HTTP/HTTPS), sends to pipeline. |
| **Feature extraction** | Packet size, flow duration, bytes transferred, protocol (TCP=6, UDP=17, ICMP=1). |
| **ML model**       | Loaded from `attack_model.pkl`; predicts Attack or Normal per packet. |
| **Database**       | Stores each prediction with src_ip, dst_ip, host, result, etc.      |
| **Backend (Django)** | Serves dashboard, `/stats/`, `/live-traffic/`, `/load-demo/`.       |
| **Frontend**       | Real-time table, stat cards, bar chart (Attack vs Normal).          |

---

## 5. Modules

### 5.1 Packet Capture Module

- Uses **Scapy** to sniff packets on the default (or specified) interface.  
- Supports **IPv4** and **IPv6**.  
- Extracts **Source IP** and **Destination IP** from the IP/IPv6 layer.  
- For **HTTP (port 80)** and **HTTPS (port 443)**, extracts **Host/SNI** (website) from the payload.  
- Runs in a background thread when the Django server starts (or via standalone script).  
- Requires **root/sudo** (or `CAP_NET_RAW`) for raw socket access on Linux.  

### 5.2 Feature Extraction & ML Module

- For each captured packet: **packet_size**, **flow_duration**, **bytes_transferred**, **protocol**.  
- **Protocol** is encoded as: TCP = 6, UDP = 17, ICMP = 1 (standard IP protocol numbers).  
- Pre-trained model (e.g. scikit-learn classifier) is loaded from `model/attack_model.pkl`.  
- Model output is normalized to **"attack"** or **"normal"** and stored in the database.  

### 5.3 Database Module

- **AttackLog** model: packet_size, flow_duration, bytes_transferred, protocol, result, src_ip, dst_ip, host, time.  
- All packets (with or without live capture) are logged for dashboard and analysis.  

### 5.4 Dashboard Module

- **Stats:** Total packets, Attack count, Normal count (from database).  
- **Live packet table:** Last 10 packets with Source IP, Destination IP, Website/Host, Size, Protocol, Status.  
- **Chart:** Bar chart of Attack vs Normal.  
- **Demo data:** One-click load of sample packets for presentation.  

---

## 6. Technology Stack

| Layer       | Technology / Tool |
|------------|--------------------|
| Backend    | Django 6.x         |
| Packet capture | Scapy (IPv4, IPv6, TCP, UDP, Raw) |
| ML        | Scikit-learn, joblib (model persistence) |
| Database   | SQLite (default)   |
| Frontend  | HTML5, CSS3, JavaScript, Chart.js |
| Server     | Django development server (or production WSGI/ASGI) |

---

## 7. Implementation Highlights

- **Real-time capture:** Sniffer runs in a daemon thread; packets are processed and stored as they arrive.  
- **Host/website detection:** HTTP Host header (port 80) and TLS SNI (port 443) are parsed to show which website is being accessed.  
- **Demo mode:** If live capture is not possible (e.g. no sudo), “Load demo data” inserts sample packets so the dashboard still shows Source IP, Destination IP, and Website.  
- **Industry-level UI:** Professional dashboard with stat cards, table, and chart for clear presentation to stakeholders.  

---

## 8. How to Run (Summary)

1. **Install:** `pip install django scapy scikit-learn joblib`  
2. **Migrate:** `python manage.py migrate`  
3. **Run (no capture):** `python manage.py runserver`  
4. **Run (with live capture):** `sudo ../venv/bin/python manage.py runserver`  
5. **Demo data:** Open dashboard → click “Load demo data (for presentation)”.  
6. **Simulate attack (to show attack source):** Click “Simulate attack (sir ko dikhane ke liye)”. This adds packets with **Source IP = 203.0.113.99** marked as ATTACK — so the evaluator can see clearly that **this source IP is the attacker**.

Detailed steps are in **README.md**. For **step-by-step demo and how to explain attack source to sir**, see **DEMO_GUIDE_FOR_SIR.md**.

---

## 9. Demonstrating Attack Source (Sir / Evaluator Ko Dikhana)

- **Attack source** = the **Source IP** of packets that the AI classifies as **Attack**. The dashboard shows this in the “Source IP” column; when Status = **ATTACK**, that row’s Source IP is the attacking host.
- To demonstrate: click **“Simulate attack (sir ko dikhane ke liye)”**. The system inserts attack packets from a single IP: **203.0.113.99**. In the table, point out: “This Source IP (203.0.113.99) is the attacker; the system has detected it as an attack.” The red alert banner and increased Attack count reinforce the result.
- Full explanation and one-page cheat sheet for presentation are in **DEMO_GUIDE_FOR_SIR.md**.

---

## 10. Results

- **Dashboard** shows Total Packets, Attacks, Normal counts.  
- **Packet table** shows last 10 packets with **Source IP, Destination IP, Website/Host**, Size, Protocol, and Status (Attack/Normal).  
- **Bar chart** visualizes Attack vs Normal traffic.  
- **Demo data** ensures the dashboard is presentable even without live capture.  

---

## 11. Conclusion

CyberGuard AI implements an **AI-based cyber attack detection system** at an **industry level**, with real-time packet capture, ML-based classification, and a clear dashboard showing source, destination, and website information. The system is suitable for demonstration, evaluation, and as a base for further development (e.g. other ML models, alerting, or integration with SIEM).

---

## 12. References

- Django: https://www.djangoproject.com/  
- Scapy: https://scapy.net/  
- Scikit-learn: https://scikit-learn.org/  
- Network Intrusion Detection: standard NIDS literature and datasets (e.g. NSL-KDD, CICIDS) for training the ML model.  

---

*Document prepared for project explanation and presentation (AI-Based Cyber Attack Detection System — Industry Level).*
