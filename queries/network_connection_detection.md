# Network Connection Detection

## Objective

Detect network connections created by processes using Sysmon Event ID 3.

## Data Source

Sysmon Event ID 3 - Network Connection

## Description

This detection monitors outbound network connections from Windows endpoints and helps identify suspicious communication patterns.

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| table _time User Image DestinationIp DestinationPort DestinationHostname
| sort -_time

## Suspicious Network Indicators

Investigate connections involving:

- Unknown external IP addresses
- Unusual destination ports
- Connections from unusual processes
- Command-line tools making outbound connections
- Office applications creating network connections
- Scripts or interpreters communicating externally

## Example Investigation

Observed:

Process:
C:\Windows\System32\nslookup.exe

Destination:
192.168.159.2:53

Assessment:

Normal DNS resolution activity.

Observed:

Process:
OneDrive.exe

Destination Port:
443

Assessment:

Expected HTTPS communication.

## MITRE ATT&CK Mapping

### Technique

**T1049 - System Network Connections Discovery**

### Description

Attackers may collect information about network connections to understand communication paths and identify available resources.

### Detection Source

- Sysmon Event ID 3
- Splunk Network Connection Query

### Investigation Focus

Analyst should review:

- Source process
- Destination IP
- Destination port
- User activity
- Process legitimacy

## Analyst Conclusion

### Findings

Network connections were observed through Sysmon Event ID 3 logs collected in Splunk.

### Assessment

The analyst should determine whether the connection is:

- Expected application behavior
- User activity
- Suspicious external communication

### Recommended Actions

If suspicious activity is identified:

- Investigate the process owner
- Review related process creation events
- Check destination reputation
- Review additional endpoint activity
- Create an alert rule if required

### Final Verdict

Activity requires validation based on process behavior and destination context.