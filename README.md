# NetScan - Advanced Network security Scanner

**NetScan** is a comprehensive, Flask-based network security and vulnerability scanning tool. It allows administrators to discover devices on their network, scan for open ports, detect operating systems, and identify known CVE vulnerabilities.

## ✨ Features

- **Device Discovery**: Fast ARP-based discovery (admin) and ICMP/TCP Ping sweep fallbacks.
- **Port Scanning**: Multi-threaded Nmap-powered port analysis with version and service detection.
- **Vulnerability Assessment**: Cross-references discovered services with the NVD (National Vulnerability Database) for known CVEs.
- **Interactive Dashboard**: Modern UIS for managing scans, viewing vulnerability risk scores, and managing users.
- **Reporting**: Automated generation of professional PDF and HTML security reports.
- **Email Alerts**: Real-time SMTP alerts for critical vulnerabilities found during scans.
- **RBAC (Role Based Access Control)**: Secure Admin and User panels with separate privileges.

## 🛠️ Tech Stack

- **Backend**: Python 3.x, Flask
- **Scanning**: Scapy, python-nmap (System Nmap required)
- **Database**: SQLite
- **Frontend**: HTML5, Vanilla CSS, Jinja2
- **PDF Generation**: WeasyPrint / xhtml2pdf

## 🚀 Setup & Installation

### Prerequisites
- Python 3.8+
- **Nmap** (must be installed on your system)
  - Windows: [Download Nmap](https://nmap.org/download.html)
  - Linux: `sudo apt install nmap`

### 1. Clone the project
```bash
git clone https://github.com/sonugupta6045/NetScan.git
cd NetScan
```

### 2. Create a Virtual Environment
```bash
python -m venv venv
# Windows:
.\venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables
Create a `.env` file in the project root:
```env
SECRET_KEY=your-secret-key
NVD_API_KEY=your-nvd-api-key (optional)
NETWORK_RANGE=192.168.1.0/24
SCAN_TIMEOUT=300

# SMTP for Email Alerts
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASS=your-app-password
ALERT_EMAIL=admin@example.com
```

### 5. Run the Application
```bash
python dashboard/app.py
```
Visit `http://127.0.0.1:5000` in your browser.

## 🛡️ Important Security Note
**NetScan** requires specific network permissions to perform ARP scans and OS fingerprinting. 
- **Windows**: Run the terminal as **Administrator**.
- **Linux**: Use `sudo` or grant Python capabilities:
  ```bash
  sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which python3))
  ```

## 📄 License
This project is for educational purposes as part of the Tata Strive program.
