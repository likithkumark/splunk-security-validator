# SOC Investigation Playbook

## Overview

This document defines the standard workflow used by SOC analysts to investigate security alerts generated from endpoint telemetry.

The playbook provides a structured approach for:

- Alert triage
- Event validation
- Evidence collection
- Threat analysis
- Incident escalation

---

## Investigation Objective

The goal of the investigation process is to determine:

- Whether the activity is legitimate or malicious
- The affected system and user
- The attacker behavior involved
- The required response actions

---

# Alert Triage Process

## Step 1 — Alert Review

When an alert is generated, the analyst should review:

- Alert name
- Detection source
- Timestamp
- Affected endpoint
- User account
- Process involved
- Severity level

---

## Step 2 — Validate Activity

Determine whether the activity is:

- Normal user behavior
- Expected administrative activity
- Suspicious behavior
- Confirmed malicious activity

---

## Step 3 — Collect Evidence

Collect relevant information:

- Process details
- Command-line arguments
- File information
- Network connections
- Registry changes
- User activity logs

---

# Severity Classification

## Critical Severity

Immediate response required.

### Examples

- Active malware infection
- Confirmed data exfiltration
- Privilege escalation
- Unauthorized persistence mechanism

### Response

- Isolate affected endpoint
- Escalate to incident response team
- Preserve evidence

---

## High Severity

Requires urgent investigation.

### Examples

- Suspicious PowerShell execution
- Registry Run Key persistence
- Unknown executable execution
- Malicious network communication

### Response

- Investigate activity
- Validate user action
- Collect additional evidence

---

## Medium Severity

Requires analyst validation.

### Examples

- Unknown network connections
- Unusual application behavior
- Suspicious file creation

### Response

- Review logs
- Check reputation
- Monitor additional activity

---

## Low Severity

Informational activity.

### Examples

- Normal administrative tools
- Expected application communication
- User-generated events

### Response

- Document findings
- Close alert if legitimate

---

# Evidence Collection and Investigation Workflow

## Evidence Collection

During an investigation, collect:

- Event timestamps
- Hostname
- Username
- Process information
- Command-line arguments
- File paths
- File hashes
- Network connections
- Registry changes
- Related security events

---

# Investigation Workflow

## Phase 1 — Identify

Determine:

- What happened?
- When did it happen?
- Which system was affected?
- Which user was involved?

---

## Phase 2 — Analyze

Review:

- Process behavior
- Parent-child relationships
- Network activity
- File activity
- Persistence mechanisms

---

## Phase 3 — Correlate

Compare related events:

- Sysmon Event ID 1 - Process Creation
- Sysmon Event ID 3 - Network Connection
- Sysmon Event ID 11 - File Creation
- Sysmon Event ID 13 - Registry Modification

---

## Phase 4 — Decide

Classify the activity as:

- Benign
- Suspicious
- Malicious

Document the reason for the decision.

---

# Incident Escalation

## When to Escalate

Escalate an alert when:

- Malicious activity is confirmed
- Multiple systems are affected
- User credentials may be compromised
- Persistence mechanisms are discovered
- Data theft is suspected

---

## Escalation Information

Provide:

- Incident summary
- Affected hostname
- User account
- Detection source
- Timeline of events
- Evidence collected
- Actions already performed
- Recommended next steps

---

# Investigation Report Template

## Alert Information

Alert Name:

Detection Source:

Severity:

Date and Time:

Analyst:

---

## Affected Asset

Hostname:

IP Address:

User Account:

Operating System:

---

## Investigation Summary

Describe:

- What triggered the alert
- What activity was observed
- Evidence collected
- Final determination

---

## Findings

Example:

```
PowerShell execution detected from endpoint.

Process details were reviewed.

No malicious activity identified.
```

---

## Final Verdict

Classification:

- True Positive
- False Positive
- Benign Activity
- Requires Monitoring

---

## Analyst Notes

Document additional observations and recommendations.

---

# Final Conclusion

A structured SOC investigation process helps analysts consistently evaluate alerts, collect evidence, determine risk, and respond effectively to security incidents.

The investigation workflow should always include:

- Alert validation
- Evidence collection
- Event correlation
- Risk assessment
- Proper documentation