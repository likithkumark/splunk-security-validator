# Detection Testing Report

## Overview

This document records the testing performed on security detections created in the Splunk Security Validator project.

The objective of testing is to verify that security events are generated correctly, collected by Splunk, and detected using SPL queries.

---

# Testing Environment

## Environment Details

| Component | Details |
|-----------|---------|
| Operating System | Windows Endpoint |
| Log Source | Sysmon |
| SIEM Platform | Splunk Enterprise |
| Data Collection | Splunk Universal Forwarder |

---

# Detection Test Cases

## Test Case 1 — PowerShell Detection

### Objective

Validate detection of PowerShell execution activity.

### Simulation

Executed PowerShell on the Windows endpoint.

### Expected Event

```
Sysmon Event ID 1 - Process Creation
```

### Detection Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*powershell.exe"
| table _time User Image CommandLine ParentImage
| sort -_time
```

### Result

Status: Passed ✅

### Analysis

PowerShell execution was successfully detected through Sysmon process creation logs and displayed in Splunk.

---

# Test Case 2 — Process Creation Detection

## Objective

Validate monitoring of process execution activity.

### Simulation

Executed applications and system processes on the endpoint.

### Expected Event

```
Sysmon Event ID 1 - Process Creation
```

### Detection Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| table _time User Image ParentImage CommandLine
| sort -_time
```

### Result

Status: Passed ✅

### Analysis

Process creation events were collected and analyzed successfully in Splunk.

---

# Test Case 3 — Network Connection Detection

## Objective

Validate detection of network communication activity.

### Simulation

Generated outbound network connections from the endpoint.

### Expected Event

```
Sysmon Event ID 3 - Network Connection
```

### Detection Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| table _time User Image DestinationIp DestinationPort DestinationHostname
| sort -_time
```

### Result

Status: Passed ✅

### Analysis

Network connection events were visible in Splunk and available for investigation.

---

# Test Case 4 — File Creation Detection

## Objective

Validate detection of newly created files.

### Simulation

Created files on the Windows endpoint.

### Expected Event

```
Sysmon Event ID 11 - File Creation
```

### Detection Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
| table _time User Image TargetFilename
| sort -_time
```

### Result

Status: Passed ✅

### Analysis

File creation activity was successfully collected and monitored.

---

# Test Case 5 — Registry Modification Detection

## Objective

Validate detection of registry changes used for persistence monitoring.

### Simulation

Modified Windows Run Registry Key.

### Expected Event

```
Sysmon Event ID 13 - Registry Value Modified
```

### Detection Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
| table _time User Image TargetObject Details
| sort -_time
```

### Result

Status: Passed ✅

### Analysis

Registry modification events were detected and investigated using Splunk.

---

# Test Summary

| Detection | Sysmon Event | Status |
|-----------|-------------|--------|
| PowerShell Detection | Event ID 1 | Passed |
| Process Creation Detection | Event ID 1 | Passed |
| Network Connection Detection | Event ID 3 | Passed |
| File Creation Detection | Event ID 11 | Passed |
| Registry Modification Detection | Event ID 13 | Passed |

---

# Conclusion

All implemented detections were successfully tested in the SOC lab environment.

The testing confirmed that:

- Sysmon events were generated correctly
- Logs were collected by Splunk
- SPL queries returned expected results
- Detection documentation matched observed activity

This validation process demonstrates the workflow used by SOC analysts during detection development and testing.s