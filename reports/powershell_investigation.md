# PowerShell Investigation Report
## Alert Overview

### Detection Name
PowerShell Process Execution Detection

### Data Source
Sysmon Event ID 1 - Process Creation

### Description
This investigation analyzes PowerShell execution activity detected through Sysmon logs collected in Splunk.

### Objective
Determine whether the PowerShell execution is legitimate administrative activity or potentially malicious behavior.

## Investigation Steps

### 1. Identify the User

Check the user account that executed PowerShell.

Field:
- User

Questions:
- Is this a known administrator?
- Is the activity expected?

### 2. Analyze Command Line

Review the PowerShell command executed.

Look for suspicious indicators:

- Encoded commands (`-enc`)
- Hidden execution (`-w hidden`)
- Download commands
- Script execution from unusual locations

### 3. Analyze Parent Process

Review:

Field:
- ParentImage

Examples:

Normal:
- explorer.exe → powershell.exe
- cmd.exe → powershell.exe

Suspicious:
- winword.exe → powershell.exe
- excel.exe → powershell.exe

### 4. Check Execution Time

Compare the execution time with:
- User activity
- Maintenance windows
- Known administrative tasks


## MITRE ATT&CK Mapping

### Technique

**T1059.001 - Command and Scripting Interpreter: PowerShell**

### Description

Attackers commonly use PowerShell to execute commands, download payloads, perform reconnaissance, and bypass traditional security controls.

### Detection Source

- Sysmon Event ID 1 (Process Creation)
- Splunk SPL Detection Query

### Investigation Focus

Analyst should verify:

- User account
- Command line arguments
- Parent process
- Network activity
- File activity

## Analyst Conclusion

### Findings

PowerShell execution was observed through Sysmon Event ID 1 process creation logs.

### Assessment

The activity should be classified based on:

- User legitimacy
- Command line arguments
- Parent process relationship
- Associated network or file activity

### Recommended Actions

If suspicious activity is confirmed:

- Isolate the affected endpoint
- Collect additional logs
- Review related processes
- Investigate user activity
- Create detection improvements

### Final Verdict

Pending further investigation based on collected evidence.