# File Creation Detection

## Objective

Detect suspicious file creation activity on Windows endpoints using Sysmon Event ID 11.

## Data Source

Sysmon Event ID 11 - File Create

## Description

File creation monitoring helps SOC analysts identify:

- Malware dropping files
- Script creation activity
- Unauthorized file changes
- Suspicious executables
- Persistence-related file creation

This detection focuses on newly created files and the process responsible for creating them.

---

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
| table _time User Image TargetFilename
| sort -_time
```

## Detection Logic

The query identifies:

- Time of file creation
- User account involved
- Process creating the file
- Created file path

Analysts should investigate whether the created file is expected or suspicious.

---

# Suspicious File Creation Indicators

Investigate file creation events involving:

- Executable files (`.exe`)
- PowerShell scripts (`.ps1`)
- Batch files (`.bat`)
- VB scripts (`.vbs`)
- Files created in temporary folders
- Files created in user directories
- Files created in Startup folders
- Unknown files created by unusual processes

---

# Investigation Workflow

## Step 1 — Identify Creating Process

Review:

- Image
- User
- Process path
- Parent process

Example:

```
Image:
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

---

## Step 2 — Analyze Created File

Check:

- File name
- File extension
- File location
- File hash
- Digital signature
- Reputation

---

## Step 3 — Correlate Events

Review related:

- Process Creation events (Sysmon Event ID 1)
- Network Connection events (Sysmon Event ID 3)
- Registry Modification events (Sysmon Event ID 13)

---

# SOC Lab Example

## Observed Event

Created File:

```
C:\Users\Public\soc_test_file.ps1
```

Process:

```
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

User:

```
DESKTOP-5AIC8CL\feved
```

Event:

```
Sysmon Event ID 11 - File Create
```

---

## Analysis

PowerShell created a script file in a public user directory.

This activity was generated as part of a controlled SOC lab test.

In a production environment, analysts should verify:

- User intent
- Script contents
- File hash
- Parent process
- Network activity

---

# MITRE ATT&CK Mapping

## Technique

**T1105 - Ingress Tool Transfer**

## Description

Attackers may transfer files to compromised systems to execute tools, malware, or scripts.

## Detection Source

- Sysmon Event ID 11
- Splunk File Creation Query

## Investigation Focus

Analyst should review:

- Created file path
- Creating process
- File reputation
- Network activity
- Related execution events

---

# Analyst Conclusion

## Findings

File creation activity was successfully detected using Sysmon Event ID 11 and analyzed in Splunk.

## Assessment

The detection provides visibility into files created by processes on Windows endpoints.

File creation should be investigated based on:

- File location
- File type
- Creating process
- User activity
- Related events

## Recommended Actions

For suspicious file creation:

- Collect file hash
- Analyze file reputation
- Review process execution
- Check network connections
- Create an alert if malicious behavior is confirmed

## Final Verdict

File creation monitoring is an important SOC capability for detecting malware activity, unauthorized changes, and attacker behavior.