# SOC Dashboard Documentation

## Overview

This document describes the design and purpose of the SOC monitoring dashboard built using Splunk.

The dashboard provides security visibility by monitoring Windows endpoint activity collected through Sysmon events.

The dashboard helps SOC analysts:

- Monitor security events
- Identify suspicious activity
- Investigate alerts
- Track detection trends
- Review endpoint behavior

---

# Dashboard Objective

The objective of this dashboard is to provide a centralized view of:

- Process execution activity
- Network connections
- File creation events
- Registry modifications
- PowerShell activity

---

# Data Sources

## Sysmon Logs

The dashboard uses the following Sysmon events:

| Event ID | Description |
|----------|-------------|
| Event ID 1 | Process Creation |
| Event ID 3 | Network Connection |
| Event ID 11 | File Creation |
| Event ID 13 | Registry Modification |

---

# Dashboard Panels

## Panel 1 — Total Security Events

### Purpose

Displays the total number of security events collected from endpoints.

### SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational"
| stats count
```

### Use Case

Provides overall visibility into endpoint activity.

---

# Panel 2 — Process Creation Activity

## Purpose

Monitors processes executed on Windows endpoints.

### SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| table _time User Image ParentImage CommandLine
| sort -_time
```

### Investigation Focus

Analysts should review:

- Suspicious executables
- Parent-child relationships
- Command-line arguments
- User activity

---

# Panel 3 — PowerShell Activity Monitoring

## Purpose

Tracks PowerShell execution activity.

### SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search Image="*powershell.exe"
| table _time User Image ParentImage CommandLine
| sort -_time
```

### Investigation Focus

Review:

- Encoded commands
- Script execution
- Download activity
- Suspicious parent processes

---

# Panel 4 — Network Connection Monitoring

## Purpose

Displays outbound network communication from endpoints.

### SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| table _time User Image DestinationIp DestinationPort DestinationHostname
| sort -_time
```

### Investigation Focus

Review:

- Unknown destinations
- Suspicious ports
- Process making the connection
- External communication

---

# Panel 5 — File Creation Monitoring

## Purpose

Tracks files created by processes.

### SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
| table _time User Image TargetFilename
| sort -_time
```

### Investigation Focus

Review:

- Suspicious file paths
- Executable files
- Script files
- Temporary folders

---

# Panel 6 — Registry Persistence Monitoring

## Purpose

Detects registry modifications related to persistence.

### SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
| search TargetObject="*CurrentVersion\\Run*"
| table _time User Image TargetObject Details
| sort -_time
```

### Investigation Focus

Review:

- Registry Run Keys
- Modified values
- Executables configured for startup
- Process responsible for change

---

# Detection Statistics

## Alert Count by Event Type

### SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational"
| stats count by EventCode
```

### Purpose

Shows the distribution of detected Sysmon events.

---

# Top Processes Observed

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| stats count by Image
| sort -count
```

### Purpose

Identifies frequently executed processes.

---

# Top Network Destinations

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| stats count by DestinationIp
| sort -count
```

### Purpose

Identifies frequently contacted destinations.

---

# Analyst Workflow

When reviewing the dashboard:

1. Check unusual event spikes
2. Review suspicious processes
3. Investigate network communication
4. Analyze created files
5. Review registry changes
6. Correlate related events
7. Document findings

---

# Dashboard Benefits

This SOC dashboard provides:

- Centralized monitoring
- Faster alert investigation
- Endpoint visibility
- Detection correlation
- Incident response support

---

# Final Conclusion

The Splunk SOC dashboard provides security analysts with visibility into endpoint activity and helps identify suspicious behavior through Sysmon-based detections.

The dashboard supports monitoring, investigation, and incident response activities in a SOC environment.