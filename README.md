# Network Security Monitor
### Network Traffic Analysis & Security Monitoring

A Python and Flask-based web application designed to monitor network security, analyze network traffic, identify potential security concerns, and provide actionable security insights through an interactive dashboard.

## Project Overview

Network Security Monitor combines network scanning, packet analysis, and security insights into a single web-based platform. It helps users examine network activity, identify potentially exposed services, analyze packet captures, and understand security observations.

## Key Features

- **User Authentication:** Secure login and session-based dashboard access.
- **Network Scanner:** Scan authorized private and localhost IP addresses using Nmap.
- **Packet Analyzer:** Upload and analyze PCAP/PCAPNG files using Wireshark TShark.
- **Security Insights:** Generate rule-based observations from scan and packet analysis results.
- **Security Assistant:** An integrated assistant interface to help users understand security findings.
- **Security Reports:** Generate downloadable security analysis reports.
- **Health Monitoring:** Application health-check endpoint.

## Screenshots

### Login
![Login](screenshots/Login.png)

### Main Dashboard
![Main Dashboard](screenshots/Main%20Dashboard.png)

### Network Scanner
![Network Scanner](screenshots/Network%20Scanner.png)

### Packet Analyzer
![Packet Analyzer](screenshots/Packet%20Analyzer.png)

### Security Insights
![Security Insights](screenshots/Security%20insights.png)

### Security Assistant
![AI Assistant](screenshots/AI%20assistant.png)

### Downloadable Security Reports
![Security Report](screenshots/Download%20Security%20Report%201.png)

![Security Report](screenshots/Download%20Security%20Report%202.png)

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application development |
| Flask | Web framework and backend |
| Nmap | Network scanning |
| Wireshark / TShark | Packet capture analysis |
| SQLite | User authentication database |
| HTML and CSS | Frontend interface |
| Git and GitHub | Version control |

## Project Structure

```text
NetworkSecurityMonitor/
│
├── app.py
├── create_admin.py
├── requirements.txt
│
├── modules/
│   ├── ai_assistant.py
│   ├── auth.py
│   ├── packet_analyzer.py
│   ├── scanner.py
│   └── security_insights.py
│
├── templates/
│   ├── index.html
│   └── login.html
│
├── static/
│   └── style.css
│
├── screenshots/
│
├── uploads/
│
├── test_analyzer.py
├── test_insights.py
└── .gitignore
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/vtu28347-ai/NetworkSecurityMonitor.git
cd NetworkSecurityMonitor
```

### 2. Create a virtual environment

```bash
py -m venv .venv
```

Activate it in Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
py -m pip install -r requirements.txt
```

### 4. Install external tools

Install the following tools:

- [Nmap](https://nmap.org/download.html)
- [Wireshark](https://www.wireshark.org/download.html)

Ensure that TShark is installed and that its executable path matches the configuration in `modules/packet_analyzer.py`.

### 5. Configure the Flask secret key

In Windows PowerShell:

```powershell
$env:FLASK_SECRET_KEY = py -c "import secrets; print(secrets.token_hex(32))"
```

### 6. Create an administrator account

```powershell
py create_admin.py
```

Follow the prompts to create your login credentials.

### 7. Run the application

```powershell
py app.py
```

Open your browser and visit:

```text
http://127.0.0.1:5000
```

Log in using the administrator account you created.

## Testing

Run the available analyzer and security-insight tests:

```powershell
py test_analyzer.py
py test_insights.py
```

## Security and Usage Notes

- Perform network scans only on systems and networks for which you have explicit authorization.
- Use packet captures that you are permitted to analyze.
- Packet captures may contain sensitive network information. Do not upload private captures or credentials to the public repository.
- Security insights are rule-based observations and should be treated as indicators for further investigation, not definitive proof of malicious activity.
- This project is an academic demonstration and is not a substitute for a production-grade network security monitoring platform.

## Future Enhancements

- Real-time network traffic monitoring.
- Advanced anomaly detection using machine learning.
- Improved threat intelligence integration.
- Automated security recommendations and remediation guidance.
- Enhanced alerting and monitoring capabilities.

## Author

**Jai Singh**

B.Tech – Computer Science and Engineering

GitHub: [vtu28347-ai](https://github.com/vtu28347-ai)

---

*Developed as an academic cybersecurity project focused on network monitoring, packet analysis, and security awareness.*