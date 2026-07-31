# PowerShell Detection

## Objective

Detect PowerShell execution activity on Windows endpoints using Sysmon Event ID 1 (Process Creation).

## Data Source

Sysmon Event ID 1 - Process Creation

## Description

PowerShell is a legitimate Windows administration tool but is frequently abused by attackers for:

- Script execution
- Payload execution
- System discovery
- Persistence
- Malware activity

This detection monitors PowerShell processes and analyzes execution behavior.

---

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*powershell.exe"
| table _time User Image CommandLine ParentImage
| sort -_time
```

---

## Detection Logic

The query identifies:

- PowerShell execution time
- User account running PowerShell
- PowerShell executable path
- Command-line arguments
- Parent process

Analysts should investigate PowerShell activity based on command behavior and execution context.

---

# Suspicious PowerShell Indicators

Investigate PowerShell activity involving:

- Encoded commands
- Download commands
- Execution from temporary folders
- Unknown scripts
- External network connections
- Unusual parent processes
- Obfuscated commands

Examples:

```
powershell.exe -enc <encoded_command>
```

```
powershell.exe Invoke-WebRequest
```

```
powershell.exe -ExecutionPolicy Bypass
```

---

# Investigation Workflow

## Step 1 — Review Command Line

Analyze:

- Commands executed
- Script paths
- Parameters
- Encoded content

---

## Step 2 — Review Parent Process

Identify which process launched PowerShell.

Examples:

```
cmd.exe → powershell.exe
```

```
winword.exe → powershell.exe
```

Office applications spawning PowerShell require investigation.

---

## Step 3 — Correlate Events

Review:

- Process Creation events (Sysmon Event ID 1)
- Network Connection events (Sysmon Event ID 3)
- File Creation events (Sysmon Event ID 11)
- Registry Modification events (Sysmon Event ID 13)

---

# SOC Lab Example

## Observed Event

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
Sysmon Event ID 1 - Process Creation
```

---

## Analysis

PowerShell execution was detected on the endpoint.

The activity was generated during SOC lab testing.

Analyst should validate:

- Command-line arguments
- Parent process
- Script location
- User activity
- Network communication

---

# MITRE ATT&CK Mapping

## Technique

**T1059.001 - Command and Scripting Interpreter: PowerShell**

## Description

Attackers may abuse PowerShell to execute commands, run scripts, download payloads, and perform post-compromise activities.

## Detection Source

- Sysmon Event ID 1
- Splunk Process Creation Query

## Investigation Focus

Analyst should review:

- PowerShell command line
- Encoded commands
- Script execution paths
- Parent-child process relationship
- Network activity

---

# Analyst Conclusion

## Findings

PowerShell execution was successfully detected using Sysmon Event ID 1 and analyzed in Splunk.

## Assessment

PowerShell activity must be analyzed with context because it is commonly used for both administration and attacks.

## Recommended Actions

For suspicious PowerShell execution:

- Review command arguments
- Check script contents
- Analyze parent process
- Verify user activity
- Check related network connections
- Create an alert rule if malicious behavior is confirmed

## Final Verdict

PowerShell monitoring is a critical SOC detection capability for identifying malicious scripting activity and attacker behavior.