# Registry Modification Detection

## Objective

Detect suspicious registry modifications on Windows endpoints using Sysmon Registry Events.

## Data Source

Sysmon Event ID 12, 13, and 14

- Event ID 12 - Registry object created or deleted
- Event ID 13 - Registry value modified
- Event ID 14 - Registry key/value renamed

## Description

Registry modifications can indicate:

- Persistence
- Defense evasion
- Unauthorized configuration changes
- Security control bypass attempts

This detection focuses on important registry locations commonly abused by attackers.

---

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
| table _time User Image TargetObject Details
| sort -_time
```

---

# Run Key Persistence Investigation

## Observed Event

Registry Path:

```
HKU\S-1-5-21-63270732-372173905-3978539697-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SOC_Test
```

Process:

```
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

Registry Value:

```
C:\Windows\System32\notepad.exe
```

---

## Analysis

The Windows Run registry key allows programs to start automatically when a user logs in.

Attackers commonly abuse this location to maintain persistence after gaining access to a system.

---

## Investigation Steps

Analyst should verify:

- Which user modified the registry
- Process that performed the modification
- Command line arguments
- File reputation of the configured executable
- Related process creation events
- Network connections from the created process

---

# MITRE ATT&CK Mapping

## Technique

**T1547.001 - Registry Run Keys / Startup Folder**

## Description

Attackers may modify Registry Run Keys to achieve persistence by automatically executing programs when a user logs in.

## Detection Source

- Sysmon Event ID 13
- Splunk Registry Modification Query

## Investigation Focus

Analyst should review:

- Registry path modified
- Process making the change
- User account involved
- Executable referenced in the registry
- Related process and network activity

---

# Analyst Conclusion

## Findings

Registry modification activity was successfully detected using Sysmon Event ID 13 and analyzed in Splunk.

## Assessment

The detected registry change modified the Windows Run Key:

Registry Location:

```
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
```

Configured Program:

```
C:\Windows\System32\notepad.exe
```

This activity was generated as part of a controlled SOC lab test.

---

## Recommended Actions

For real-world alerts:

- Verify whether the registry modification was authorized
- Identify the user and process responsible
- Investigate the configured executable
- Check file hash reputation
- Review related process creation and network events

---

# Final Verdict

Registry Run Key modifications should be investigated because they are commonly used for persistence by attackers.