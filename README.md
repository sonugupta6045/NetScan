# NetScan — Advanced Network Security Scanner

> A professional-grade, Flask-based network security and vulnerability scanning platform for IT administrators and security researchers.

---

## Overview

**NetScan** provides end-to-end network visibility — from live device discovery and deep port analysis to real-time CVE vulnerability assessment and automated security reporting. Built with a modern, role-aware architecture, it enables security teams to rapidly identify and respond to threats across their infrastructure.

---

## ✨ Key Features

| Feature | Description |
|---|---|
| **Device Discovery** | ARP-based discovery (privileged) with ICMP/TCP Ping sweep fallbacks |
| **Port Scanning** | Multi-threaded Nmap-powered analysis with service and version detection |
| **Vulnerability Assessment** | Cross-references live services against the NVD (National Vulnerability Database) for known CVEs |
| **Interactive Dashboard** | Responsive UI for managing scans, reviewing risk scores, and administering users |
| **Automated Reporting** | Generates professional PDF and HTML security reports on demand |
| **Email Alerts** | Real-time SMTP notifications for critical vulnerabilities discovered during scans |
| **RBAC** | Role-Based Access Control with separate Admin and User privilege tiers |

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| **Backend** | Python 3.x, Flask |
| **Scanning Engine** | Scapy, python-nmap (requires system Nmap) |
| **Database** | SQLite |
| **Frontend** | HTML5, Vanilla CSS, Jinja2 |
| **PDF Generation** | WeasyPrint / xhtml2pdf |

---

## 🚀 Getting Started

### Prerequisites

- Python **3.8** or higher
- **Nmap** installed on the host system:
  - **Windows:** [Download Nmap](https://nmap.org/download.html)
  - **Linux/macOS:** `sudo apt install nmap` / `brew install nmap`

---

### Installation

**1. Clone the repository**
```bash
git clone https://github.com/sonugupta6045/NetScan.git
cd NetScan
```

**2. Create and activate a virtual environment**
```bash
python -m venv venv

# Windows
.\venv\Scripts\activate

# Linux / macOS
source venv/bin/activate
```

**3. Install dependencies**
```bash
pip install -r requirements.txt
```

**4. Configure environment variables**

Create a `.env` file in the project root with the following:

```env
# Application
SECRET_KEY=your-secret-key

# Network Configuration
NVD_API_KEY=your-nvd-api-key        # Optional — increases NVD rate limits
NETWORK_RANGE=192.168.1.0/24
SCAN_TIMEOUT=300

# SMTP Email Alerts
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASS=your-app-password
ALERT_EMAIL=admin@example.com
```

**5. Launch the application**
```bash
python dashboard/app.py
```

Open your browser and navigate to `http://127.0.0.1:5000`.

---

## 🛡️ Security & Permissions

NetScan requires elevated network privileges to perform ARP scans and OS fingerprinting.

**Windows** — Run your terminal as **Administrator**.

**Linux** — Use `sudo`, or grant fine-grained capabilities to the Python binary:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which python3))
```

> ⚠️ **Responsible Use Notice:** This tool is intended exclusively for use on networks you own or have explicit written authorization to test. Unauthorized network scanning may violate local laws and regulations.

---

## 📁 Project Structure

```
NetScan/
├── dashboard/
│   ├── app.py              # Application entry point
│   ├── templates/          # Jinja2 HTML templates
│   └── static/             # CSS, JS, and assets
├── scanner/
│   ├── discovery.py        # Device discovery (ARP / ICMP)
│   ├── port_scan.py        # Nmap port scanning logic
│   └── vuln_check.py       # NVD CVE cross-referencing
├── reports/                # Generated PDF / HTML reports
├── requirements.txt
└── .env                    # Environment configuration (not committed)
```

---

## 👥 Contributors

| GitHub | Role |
|---|---|
| [@sonugupta6045](https://github.com/sonugupta6045) | Project Lead & Core Developer |
| [@JerinJohn99](https://github.com/JerinJohn99) | Collaborator |

---

## 📄 License

This project was developed for educational purposes as part of the **Tata Strive** program. All rights reserved by the respective contributors.

---

<p align="center">
  Built with ❤️ for the security community
</p>