# Splunk Security Validator

A home SOC lab project built to collect, monitor, and investigate Windows security events using Splunk, Sysmon, and SPL queries.

The goal of this project is to understand how a SOC analyst detects suspicious activity, investigates alerts, and documents findings.

---

## Project Overview

This project simulates a basic Security Operations Center environment.

Windows endpoint activity is collected using Sysmon and forwarded to Splunk for monitoring and investigation.

The project focuses on:

- Security event monitoring
- Threat detection
- Log analysis
- Alert investigation
- SOC documentation

---

## Lab Setup

```
Windows VM
    |
    |
  Sysmon
    |
    |
Splunk Universal Forwarder
    |
    |
Splunk Enterprise
    |
    |
Detection Queries & Investigation
```

---

## Tools Used

- Splunk Enterprise
- Splunk Universal Forwarder
- Sysmon
- Windows Event Logs
- SPL Queries
- PowerShell
- GitHub

---

## Detection Use Cases

### Process Creation Detection

**Sysmon Event ID 1**

Monitors:

- New process execution
- Parent-child process relationships
- Command-line activity
- Suspicious execution behavior

---

### PowerShell Detection

**Sysmon Event ID 1**

Monitors:

- PowerShell execution
- Suspicious commands
- Script activity
- Possible abuse of PowerShell

---

### Network Connection Detection

**Sysmon Event ID 3**

Monitors:

- Outbound connections
- Destination IP addresses
- Suspicious communication patterns

---

### File Creation Detection

**Sysmon Event ID 11**

Monitors:

- New file creation
- Suspicious scripts
- Malware file drops

---

### Registry Modification Detection

**Sysmon Event ID 13**

Monitors:

- Registry changes
- Run Key persistence
- Suspicious startup entries

---

## Investigation Process

The investigation workflow followed in this project:

1. Collect security events
2. Review alerts in Splunk
3. Analyze process and user activity
4. Check related events
5. Determine if activity is normal or suspicious
6. Document investigation results

---

## Project Structure

```
splunk-security-validator

├── docs
│   ├── alert_rules.md
│   ├── investigation_playbook.md
│   └── soc_dashboard.md
│
├── queries
│   ├── powershell_detection.md
│   ├── process_creation_detection.md
│   ├── network_connection_detection.md
│   ├── file_creation_detection.md
│   └── registry_modification_detection.md
│
├── reports
│   └── powershell_investigation.md
│
├── screenshots
│
├── scripts
│
└── README.md
```

---

## Skills Practiced

Through this project, I practiced:

- Splunk SIEM monitoring
- Writing SPL detection queries
- Windows event investigation
- Sysmon analysis
- SOC alert triage
- Security documentation

---

## Future Improvements

Planned additions:

- More detection rules
- Automated investigation scripts
- Additional dashboards
- MITRE ATT&CK mapping
- Threat intelligence integration

---

## Author

Likith Kumar

Information Security Graduate

Interested in:

- SOC Analyst
- SIEM Monitoring
- Threat Detection
- Incident Response

---

# Screenshots

## Splunk Dashboard

![Splunk Dashboard](screenshots/splunk_dashboard.png)

---

## PowerShell Detection

![PowerShell Detection](screenshots/powershell_detection.png)

---

## Process Creation Detection

![Process Creation Detection](screenshots/process_creation_detection.png)

---

## Network Connection Detection

![Network Connection Detection](screenshots/network_connection_detection.png)

---

## File Creation Detection

![File Creation Detection](screenshots/file_creation_detection.png)

---

## Registry Modification Detection

![Registry Modification Detection](screenshots/registry_detection.png)