# Splunk Security Validator

**Windows endpoint monitoring · Sysmon · Splunk Enterprise**

A PowerShell process starts on a Windows host. Which evidence would justify escalating it? This lab follows a process creation event from the endpoint to a triage decision.

[Detection query](queries/powershell_detection.md) · [Triage playbook](docs/investigation_playbook.md) · [Investigation report](reports/powershell_investigation.md) · [Evidence gallery](#evidence-gallery)

## Walkthrough · PowerShell triage

[![Splunk search results showing PowerShell process creation events and their parent processes](screenshots/powershell_detection.png)](screenshots/powershell_detection.png)

*Open the image at full size. Read across one row from the timestamp and user to the command line and parent image.*

### 1. Understand the match

The [SPL search](queries/powershell_detection.md) selects Sysmon Event ID 1 records whose image ends in `powershell.exe`. The result table shows when the process started, the account, the executable path, its arguments and the parent executable. This search does not cover PowerShell Core’s `pwsh.exe`.

### 2. Make a decision

The screenshot shows repeated process launches. Would you close the alert, escalate it immediately or collect more evidence?

<details>
<summary><strong>Reveal the analyst assessment</strong></summary>

**Collect more evidence.** Repetition could reflect scheduled automation. The screenshot alone cannot establish who authorized the activity or what the script did.

1. Check whether the account, executable path and parent match a known job on this host.
2. Compare the command line with the expected task definition. Review the original event if the table truncates it.
3. Use the host and process GUID from the raw record to check related network connections and file writes. Verify that those event types were collected before interpreting a missing result.

**Disposition** — Open. Document an approved job before closing as expected activity. Escalate unexplained execution with corroborating evidence, such as an unexpected file write or connection. The [report](reports/powershell_investigation.md) records no confirmed compromise.

</details>

### 3. Reproduce the view

Use a Windows lab host with Sysmon process creation logging and a Splunk Universal Forwarder sending the Operational channel to Splunk Enterprise. Select a time window with known Windows PowerShell activity and run the linked SPL search in Search & Reporting. Check that the source matches your ingestion settings. If the table is empty, verify the time range, source and field extraction before drawing conclusions.

## Evidence gallery

Each link opens a full-resolution capture from the lab. These are separate searches. Correlation requires matching event identifiers and timestamps.

| Sysmon event | Capture | Question to answer |
| --- | --- | --- |
| 1 | [Process creation](screenshots/process_creation_detection.png) | Which parent launched the process? |
| 1 | [PowerShell](screenshots/powershell_detection.png) | Do the arguments match an approved task? |
| 3 | [Network connection](screenshots/network_connection_detection.png) | Is the destination expected for this process? |
| 11 | [File creation](screenshots/file_creation_detection.png) | What did the process write and where? |
| 13 | [Registry value set](screenshots/registry_detection.png) | Which value changed and what process changed it? |

[Splunk dashboard directory](screenshots/splunk_dashboard.png) · [Query library](queries/) · [Scripts](scripts/)

---

[Katakam Likith Kumar](https://github.com/likithkumark) · Information Security
