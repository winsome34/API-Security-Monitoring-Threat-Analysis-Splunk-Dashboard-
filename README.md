# 🧩 API Security Monitoring & Threat Analysis (Splunk Dashboard)

## 📘 Overview
This Splunk dashboard provides visibility into **API activity, security events, and potential cyber threats** by analyzing logs from the **BOTSv3 dataset** and a custom API log source.  
It is designed to help SOC analysts detect malicious behavior such as brute-force attacks, data exfiltration, and unauthorized access in real time.

---

## 🎯 Objectives
- Detect failed logins and brute-force attempts  
- Identify data exfiltration via large outbound traffic  
- Monitor abnormal PowerShell commands  
- Detect phishing or malicious emails  
- Visualize top accessed API endpoints  
- Track privilege escalations in Windows Event Logs  

---

## 🧠 Technologies Used
- **Splunk Enterprise**
- **Search Processing Language (SPL)**
- **BOTSv3 Dataset**
- **Custom API Logs (CSV)**

---

## 🗂️ Dashboard Panels

| Panel Title | Description |
|--------------|-------------|
| **Brute Force Detection** | Detects multiple failed login attempts from the same IP |
| **Suspicious Successful Logins** | Tracks users with multiple failed then successful logins |
| **Data Exfiltration (HTTP)** | Identifies unusually large outbound traffic |
| **Phishing and Malicious Email Detection** | Detects risky email content and attachments |
| **Privilege Escalation Events** | Detects user group modification or admin privilege changes |
| **Top Accessed Endpoints** | Shows most frequently requested API endpoints |
| **PowerShell Threat Commands** | Detects encoded or suspicious PowerShell usage |

---

## 🧰 How to Use
1. Open **Splunk Enterprise**.
2. Go to **Dashboards → Create New Dashboard → Import XML**.
3. Paste the content from `api_security_dashboard.xml`.
4. Ingest:
   - **BOTSv3 Dataset** for network, email, and PowerShell data.
   - **api_logs_sample.csv** for API activity.
5. Set:
   - `index=botsv3` for BOTSv3 events  
   - `index=api_logs` and `sourcetype=csv` for API logs  

---

## 🧾 Sample SPL Query

**Detecting Large Data Transfers**
```spl
index=botsv3 sourcetype="stream:http"
| stats sum(bytes_out) as total_bytes_out by src_ip, dest_ip
| where total_bytes_out > 5000000
| sort - total_bytes_out
