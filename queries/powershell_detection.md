# PowerShell Detection

## Objective

Detect PowerShell execution using Sysmon Event ID 1 (Process Creation).

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*powershell.exe"
| table _time User Image CommandLine ParentImage
| sort -_time