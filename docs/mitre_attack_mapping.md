# MITRE ATT&CK Mapping

## Overview

This document maps the security detections created in this SOC lab project to MITRE ATT&CK techniques.

The mapping helps understand attacker behaviors and the techniques associated with each detection.

---

# Detection Mapping

| Detection | Sysmon Event | MITRE Technique | Technique Name |
|------------|-------------|-----------------|----------------|
| PowerShell Detection | Event ID 1 | T1059.001 | PowerShell |
| Process Creation Detection | Event ID 1 | T1059 | Command and Scripting Interpreter |
| Network Connection Detection | Event ID 3 | T1049 | System Network Connections Discovery |
| File Creation Detection | Event ID 11 | T1105 | Ingress Tool Transfer |
| Registry Modification Detection | Event ID 13 | T1547.001 | Registry Run Keys / Startup Folder |

---

# Technique Details

## T1059.001 — PowerShell

### Detection

PowerShell execution monitoring.

### Sysmon Event

```
Event ID 1 - Process Creation
```

### Description

Attackers may abuse PowerShell to execute commands, run scripts, download payloads, and perform post-compromise activities.

### Detection Source

- Splunk Process Creation Query
- PowerShell Detection Rule

---

## T1059 — Command and Scripting Interpreter

### Detection

Suspicious process execution.

### Sysmon Event

```
Event ID 1 - Process Creation
```

### Description

Attackers may use command interpreters to execute malicious commands and scripts.

### Detection Source

- Process Creation Detection Rule

---

## T1049 — System Network Connections Discovery

### Detection

Network connection monitoring.

### Sysmon Event

```
Event ID 3 - Network Connection
```

### Description

Attackers may collect information about network connections to understand communication paths and available resources.

### Detection Source

- Network Connection Detection Rule

---

## T1105 — Ingress Tool Transfer

### Detection

Suspicious file creation activity.

### Sysmon Event

```
Event ID 11 - File Create
```

### Description

Attackers may transfer tools, malware, or files into a compromised environment.

### Detection Source

- File Creation Detection Rule

---

## T1547.001 — Registry Run Keys / Startup Folder

### Detection

Registry persistence monitoring.

### Sysmon Event

```
Event ID 13 - Registry Value Modified
```

### Description

Attackers may modify Registry Run Keys to automatically execute programs during user login.

### Detection Source

- Registry Modification Detection Rule

---

# SOC Investigation Usage

MITRE ATT&CK mapping helps analysts:

- Understand attacker techniques
- Prioritize alerts
- Improve detection coverage
- Communicate findings during incident response

---

# Conclusion

The detections implemented in this SOC lab provide visibility into common attacker behaviors including:

- Script execution
- Process execution
- Network communication
- File activity
- Persistence techniques

Mapping detections to MITRE ATT&CK improves threat detection and investigation capability.