<p align="center">
  🔐 Real-world AWS IAM security auditing tool built with Python & boto3
</p>
<h1 align="center">🔐 AWS IAM Security Scanner</h1>

<p align="center">
  🚀 Automated AWS IAM misconfiguration detection tool
</p>

<p align="center">
  <b>MFA • Policies • Credentials • Privilege Escalation</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-blue">
  <img src="https://img.shields.io/badge/AWS-IAM-orange">
  <img src="https://img.shields.io/badge/Status-Active-success">
  <img src="https://img.shields.io/badge/License-MIT-green">
</p>

---


## 📌 Overview
The **AWS IAM Security Scanner** is a real-world cloud security tool designed to detect IAM misconfigurations, analyze risks, and generate actionable security reports. This project demonstrates real-world IAM security auditing techniques used by cloud security engineers to identify and mitigate misconfigurations in AWS environments.
> ⚠️ Tested on a real AWS account with live IAM misconfiguration detection.

---
## ⚡ Quick Demo

```bash
$ python run_audit.py
```

CRITICAL: 2
HIGH: 3
MEDIUM: 4
LOW: 1


---

## 🚀 Features
- 🔍 Detects common IAM misconfigurations  
- 🛡️ Identifies privilege escalation risks  
- 🔑 Audits access keys and credential hygiene  
- 👤 Checks IAM users for MFA enforcement  
- 📜 Analyzes IAM policies for dangerous permissions  
- 🎭 Evaluates IAM role trust relationships  
- 📊 Generates Console, JSON, and HTML reports  
- ⚙️ Configurable scanning via YAML  
- 🧩 Modular and extensible architecture  

---

## 🧠 What This Project Demonstrates
- AWS IAM security fundamentals  
- Real-world cloud misconfiguration detection  
- Security automation using Python (boto3)  
- Risk-based severity classification (Critical → Low)  
- Practical implementation of the Principle of Least Privilege (PoLP)  

---

## 🏗️ Project Structure

```text
aws-iam-security-scanner/
├── run_audit.py             # Entry point
├── config.yaml              # Scanner configuration
├── requirements.txt
├── src/
│   ├── scanner/             # Security checks
│   ├── reporters/           # Output generators
│   └── utils/               # AWS + helper logic
├── reports/                 # Generated reports
└── tests/
```

## ⚡ How It Works
1. Connects to AWS using configured credentials  
2. Scans IAM resources (users, roles, policies, credentials)  
3. Identifies security issues based on best practices  
4. Classifies findings by severity  
5. Generates detailed reports with remediation steps  

---

## 🔄 Workflow

AWS Account → Scanner Modules → Findings → Reporters → Output (Console / JSON / HTML)

---

## ⚙️ Installation

### 1. Clone the repository
```bash
git clone https://github.com/Sakshats993/AWS-IAM-Security-Scanner
cd aws-iam-security-scanner
```
### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure AWS credentials
```bash
aws configure
```

### OR using environment variables
```bash
cp .env.example .env
```

---

## ▶️ Usage
### Run full scan
```bash
python run_audit.py
```

### Run specific module
```bash
python run_audit.py --scan-only users
```
### Use different AWS profile
```bash
python run_audit.py --profile production
```

### Disable console output
```bash
python run_audit.py --no-console
```

---

## 🔍 Security Checks Implemented
### 🔴 Root Account
- Root MFA disabled  
- Root access keys present  

### 👤 IAM Users
- Users without MFA  
- Privileged users without protection  

### 🔑 Credentials
- Old access keys  
- Long-lived active credentials  

### 📜 IAM Policies
- Full admin access (`*:*`)  
- Dangerous permissions:
  - iam:PassRole  
  - iam:CreatePolicyVersion  
  - iam:SetDefaultPolicyVersion  

### 🎭 IAM Roles
- Overly permissive trust policies (* wildcard)

---

## 📊 Sample Output
CRITICAL: 2  
HIGH: 3  
MEDIUM: 4  
LOW: 1  

Reports are stored in:
/reports/

---
## 📸 Screenshots

<p align="center">
  <img src="screenshots/scripts-command-output.png" width="48%">
  <img src="screenshots/misconfigured-user.png" width="48%">
</p>
<p align="center">
  <b>Script Output (Policy Analysis + Remediation)</b> &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; <b>Misconfigured User (No MFA + Dangerous Policy)</b>
</p>

<p align="center">
  <img src="screenshots/clean-audit.png" width="48%">
  <img src="screenshots/critical-finding.png" width="48%">
</p>
<p align="center">
  <b>Clean Audit (No Issues Detected)</b> &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; <b>Critical Finding (Root MFA Disabled)</b>
</p>

<p align="center">
  <img src="screenshots/iam-users.png" width="48%">
  <img src="screenshots/intern-user-configuration.png" width="48%">
</p>
<p align="center">
  <b>IAM Users Overview</b> &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; <b>User Configuration (Intern Test User)</b>
</p>


---

## ⚠️ Demo Finding

```json
{
  "severity": "CRITICAL",
  "title": "Root Account MFA Not Enabled",
  "resource": "root",
  "description": "Root account does not have MFA enabled",
  "remediation": "Enable MFA immediately"
}
```
Example output from a real AWS environment:

- ❗ Root account without MFA (CRITICAL)
- ⚠️ User without MFA (HIGH)
- ⚠️ Overly permissive policy (*:*) (CRITICAL)
---

## 🛠️ Configuration

### Example Configuration (config.yaml)

```yaml
scanner:
  max_key_age_days: 90
  max_inactive_days: 30

checks:
  root_mfa: true
  user_mfa: true
  policy_analysis: true
```
---

## 🧪 Testing

```bash
pytest tests/
```

---

## 🛠️ Tech Stack

- 🐍 Python (boto3)
- ☁️ AWS IAM
- ⚙️ YAML Configuration
- 📊 Jinja2 (HTML Reports)
- 🎨 Colorama (CLI Output)


---

## 🎯 Use Cases

- Cloud security auditing  
- IAM misconfiguration detection  
- Learning AWS security best practices  
- Pre-deployment security validation  

---
## 🧱 Terraform (Infrastructure Setup)

Terraform configurations are included to provision a secure IAM monitoring baseline using AWS services such as CloudTrail, AWS Config, and CloudWatch.

These configurations demonstrate infrastructure-level security automation and can be used to set up continuous monitoring for IAM activities.

⚠️ Note: Infrastructure deployment is optional and should be reviewed using `terraform plan` before applying, as it may create AWS resources that incur costs.
---
## 🛡️ Security Impact

IAM misconfigurations are a leading cause of cloud breaches. This aligns with real-world cloud attack scenarios and security audits.

- Privilege escalation paths  
- Overly permissive policies  
- Weak authentication setups  
- Long-lived credentials  
---

## 👥 Contributors

- **Sakshat S** — Project Lead, Development, Security Analysis  
- **Swasthi Kunder** — Contributor (Testing & Research)

## 🤝 Contributing

Contributions are welcome!

1. Fork the repository  
2. Create a new branch  
3. Commit your changes  
4. Open a pull request  
---

## 🚀 Future Enhancements
- Auto-remediation of findings  
- Multi-account scanning support  
- AWS Security Hub integration  
- Slack / Email alerts  
- Dashboard visualization  
- AI-based risk scoring  
- CI/CD integration for automated security checks

---

## 🛡️ Disclaimer
This tool is intended for educational and authorized security auditing purposes only. Do not use it on accounts without proper permission.

## 📄 License
This project is licensed under the MIT License.

## 🌟 Support
If you found this project useful, consider giving it a ⭐ on GitHub!

