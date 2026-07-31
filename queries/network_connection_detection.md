# Network Connection Detection

## Objective

Detect network connections created by processes on Windows endpoints using Sysmon Event ID 3.

## Data Source

Sysmon Event ID 3 - Network Connection

## Description

This detection monitors outbound network connections from Windows systems.

Network connection monitoring helps SOC analysts identify:

- Suspicious external communication
- Malware command and control activity
- Unauthorized network access
- Unusual process communication
- Potential data exfiltration attempts

---

## SPL Query

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| table _time User Image DestinationIp DestinationPort DestinationHostname
| sort -_time
```

---

## Detection Logic

The query provides visibility into:

- Time of connection
- User account
- Process creating the connection
- Destination IP address
- Destination port
- Destination hostname

Analysts should investigate connections based on process behavior and destination reputation.

---

# Suspicious Network Indicators

Investigate network connections involving:

- Unknown external IP addresses
- Suspicious destination ports
- Processes running from user directories
- Command-line tools making outbound connections
- Script interpreters communicating externally
- Unexpected applications accessing the internet
- Unknown executables creating network traffic

---

# Investigation Workflow

## Step 1 — Identify the Process

Review:

- Process name
- Process location
- User account
- Parent process
- Command-line arguments

Example:

```
Process:

C:\Windows\System32\nslookup.exe
```

---

## Step 2 — Analyze Destination

Review:

- Destination IP
- Destination port
- Domain reputation
- Geo-location
- Threat intelligence results

Example:

```
Destination:

192.168.159.2

Port:

53
```

Assessment:

DNS resolution activity.

---

## Step 3 — Correlate Related Events

Review:

- Process Creation events (Sysmon Event ID 1)
- File Creation events (Sysmon Event ID 11)
- Registry Modification events (Sysmon Event ID 13)

---

# SOC Lab Example

## Example 1 — DNS Query

Observed Process:

```
C:\Windows\System32\nslookup.exe
```

Destination:

```
192.168.159.2:53
```

Assessment:

Normal DNS resolution activity generated during testing.

Severity:

Low

---

## Example 2 — Application Communication

Observed Process:

```
OneDrive.exe
```

Destination Port:

```
443
```

Assessment:

Expected HTTPS communication from a trusted Microsoft application.

Severity:

Informational

---

# MITRE ATT&CK Mapping

## Technique

**T1049 - System Network Connections Discovery**

## Description

Attackers may gather information about network connections to understand available communication paths and system resources.

## Detection Source

- Sysmon Event ID 3
- Splunk Network Connection Query

## Investigation Focus

Analyst should review:

- Source process
- Destination IP
- Destination port
- User activity
- Process legitimacy
- Related endpoint events

---

# Analyst Conclusion

## Findings

Network connection activity was successfully detected using Sysmon Event ID 3 and analyzed in Splunk.

## Assessment

The analyst should determine whether network communication is:

- Legitimate application behavior
- Expected user activity
- Suspicious external communication
- Potential malicious activity

## Recommended Actions

For suspicious connections:

- Investigate the responsible process
- Check destination reputation
- Review process creation history
- Analyze related files
- Review additional endpoint activity
- Create detection rules if required

## Final Verdict

Network connection events require analysis based on process behavior, destination context, and user activity.