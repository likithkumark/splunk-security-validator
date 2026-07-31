# SOC Alert Rules

## Overview

This document defines detection alert rules for the SOC monitoring environment.

The alerts are based on Sysmon telemetry collected from Windows endpoints and analyzed using Splunk.

## Alert Severity Levels

| Severity | Description |
|----------|-------------|
| Critical | High confidence malicious activity requiring immediate response |
| High | Suspicious activity requiring investigation |
| Medium | Potentially risky activity requiring validation |
| Low | Informational or expected activity |

---

# Alert Rule 1 — Suspicious PowerShell Execution

## Data Source

Sysmon Event ID 1 - Process Creation

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search Image="*powershell.exe"
| table _time User Image ParentImage CommandLine
| sort -_time
```

## Severity

High

## Description

Detects PowerShell execution that may indicate scripting activity, malware execution, or attacker behavior.

## Investigation Steps

Analyst should review:

- PowerShell command line arguments
- Parent process
- User account
- Script file paths
- Related network connections
- File creation activity

---

# Alert Rule 2 — Suspicious Network Connection

## Data Source

Sysmon Event ID 3 - Network Connection

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| table _time User Image DestinationIp DestinationPort DestinationHostname
| sort -_time
```

## Severity

Medium

## Description

Detects outbound network connections from Windows processes.

Investigate connections involving:

- Unknown destinations
- Suspicious ports
- Unusual processes
- User directory executables
- Malware-related activity

## Investigation Steps

Analyst should review:

- Process making the connection
- Destination IP reputation
- Destination port
- User activity
- Related process creation events
- File hash reputation

---

# Alert Rule 3 — Suspicious File Creation

## Data Source

Sysmon Event ID 11 - File Create

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
| table _time User Image TargetFilename
| sort -_time
```

## Severity

Medium

## Description

Detects file creation activity that may indicate malware dropping files, script creation, or unauthorized changes.

Investigate files created in:

- Temporary folders
- User profile directories
- Startup locations
- System directories
- Shared folders

## Investigation Steps

Analyst should review:

- Process creating the file
- File location
- File extension
- File hash
- User activity
- Related process execution events
- Network activity

---

# Alert Rule 4 — Registry Persistence Detection

## Data Source

Sysmon Event ID 13 - Registry Value Modified

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
| search TargetObject="*CurrentVersion\\Run*"
| table _time User Image TargetObject Details
| sort -_time
```

## Severity

High

## Description

Detects modifications to Windows Registry Run Keys that may indicate persistence activity.

Attackers commonly abuse Registry Run Keys to automatically execute programs when a user logs in.

## Investigation Steps

Analyst should review:

- Registry path modified
- Process making the change
- User account
- Executable configured in the registry
- File reputation
- Related process execution events
- Network connections

---

# Alert Rule 5 — Suspicious Process Creation

## Data Source

Sysmon Event ID 1 - Process Creation

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| table _time User Image ParentImage CommandLine
| sort -_time
```

## Severity

High

## Description

Detects suspicious process execution and abnormal parent-child process relationships.

Common suspicious activity:

- Command prompt spawning PowerShell
- Office applications launching scripts
- Unknown executables from temporary folders
- Execution from user directories

## Investigation Steps

Analyst should review:

- Parent-child process relationship
- Command-line arguments
- Process location
- User account
- File hash
- Related network activity

---

# Analyst Workflow

When an alert is triggered:

1. Validate the event details
2. Identify affected user and endpoint
3. Review process behavior
4. Check related Sysmon events
5. Determine severity
6. Document investigation findings
7. Escalate if malicious activity is confirmed

---

# Final Conclusion

These SOC alert rules provide visibility into common attacker behaviors including:

- Script execution
- Network communication
- File creation
- Registry persistence
- Malicious process execution

Continuous monitoring and correlation of these events help analysts detect and investigate security incidents.