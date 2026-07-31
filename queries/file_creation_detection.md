# File Creation Detection
## Objective

Detect file creation activity on Windows endpoints using Sysmon Event ID 11.

## Data Source

Sysmon Event ID 11 - File Create

## Description

This detection monitors files created by processes and helps identify suspicious file drops, malware staging, and unauthorized script creation.

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
| table _time User Image TargetFilename
| sort -_time

## Suspicious File Creation Indicators

Investigate file creation events involving:

- Executables created in user directories
- Scripts created in temporary folders
- Files created by unusual processes
- Files created by Office applications
- Files created in Startup folders
- Files created in Windows system directories
- Unknown `.ps1`, `.exe`, `.dll`, `.bat`, or `.vbs` files

## Example Investigation

Observed:

Process:

C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe

Created File:

C:\Users\Public\soc_test_file.ps1

Assessment:

PowerShell created a script file in a shared user directory.

Further validation required:

- Review PowerShell command line
- Check file hash
- Verify user activity
- Review related process and network events


## MITRE ATT&CK Mapping

### Technique

**T1105 - Ingress Tool Transfer**

### Description

Attackers may create or transfer files onto a compromised system to execute tools, malware, or scripts.

### Detection Source

- Sysmon Event ID 11
- Splunk File Creation Query

### Investigation Focus

Analyst should review:

- File creator process
- User account
- File location
- File type
- File reputation
- Related network connections

## Analyst Conclusion

### Findings

File creation activity was successfully detected using Sysmon Event ID 11 and analyzed in Splunk.

### Assessment

The analyst must determine whether the created file is:

- Legitimate user activity
- Software installation activity
- Administrative script deployment
- Suspicious file creation by an attacker

### Recommended Actions

If suspicious activity is identified:

- Investigate the creating process
- Review PowerShell or command-line activity
- Check file hash reputation
- Analyze related network connections
- Create an alert rule if required

### Final Verdict

File creation events should be evaluated based on process behavior, file location, and user context.