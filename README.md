# Wazuh Windows Endpoint Security Monitoring

**Windows Defender and Firewall Log Integration**

This lab sends Windows endpoint security telemetry to a centralized Wazuh manager through the Wazuh Windows agent. It covers Microsoft Defender Operational events, Windows Defender Firewall text and event-channel logs, safe validation scenarios, and SOC investigation workflows.

> **Lab scope:** Use isolated lab machines and test data. Do not run malware samples or expose test services on production networks.

## Objectives

- Collect Microsoft Defender Antivirus events from `Microsoft-Windows-Windows Defender/Operational`.
- Collect Windows Defender Firewall text logs and Firewall with Advanced Security event-channel events.
- Search and investigate endpoint telemetry in Wazuh Dashboard / Discover.
- Validate collection using controlled, authorized lab scenarios.

## Architecture

```text
Windows endpoint
  └─ Wazuh agent (Logcollector + FIM)
       ├─ Defender Operational event channel
       ├─ Firewall event channel
       └─ pfirewall.log text file
             │ encrypted agent connection
             ▼
       Wazuh manager → decoder/rule analysis → indexer → Wazuh Dashboard
```

## Prerequisites

- A Wazuh manager, indexer, and dashboard reachable from the endpoint.
- A supported Windows endpoint with Windows Defender Firewall and Microsoft Defender Antivirus enabled.
- A registered, connected Wazuh agent with administrator access to its configuration.
- A second isolated lab machine for the inbound firewall test.
- Permission to run the tests and a short dashboard time range covering them.

Wazuh's Windows agent configuration is at `C:\Program Files (x86)\ossec-agent\ossec.conf`. The `localfile` sections below use the Wazuh `eventchannel` collector for Windows event channels and `syslog` for the plain-text firewall log. [Wazuh localfile reference](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html) · [Wazuh Defender collection guide](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html)

## 1. Windows Defender Event Monitoring

Add a `localfile` block for the Defender Operational channel. It supplies event metadata and event data as Windows event-channel records.

```xml
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

### Events of interest

| Event ID | Typical meaning | Initial SOC interpretation |
| --- | --- | --- |
| `1116` | Malware or potentially unwanted software detected | Detection occurred. Establish the threat name, path, user, detection time, and whether remediation followed. |
| `1117` | Defender took an action against a threat | Review the action and result; correlate with the preceding detection. |
| `1118` | Remediation action failed | Treat as unresolved until the file/process is located and containment or remediation is verified. |
| `5001` | Real-time protection disabled | Determine who or what changed the protection state, when it changed, and whether protection was restored. |
| `5007` | Defender configuration changed | Review old/new values and correlate with administrative activity, policy deployment, or suspicious tampering. |

Event wording and available data may vary by Windows version and provider. Confirm the event's rendered message and XML details in Event Viewer (`Applications and Services Logs > Microsoft > Windows > Windows Defender > Operational`) before assigning meaning.

### Defender investigation workflow

1. Pivot on `agent.name`, `data.win.system.eventID`, and the event timestamp. Inspect `full_log` and available `data.win.eventdata.*` fields.
2. For `1116`, record threat name/category, resource or file path, user, detection source, and detection status. Determine if the item was quarantined, removed, or still present.
3. Correlate `1116` with `1117` or `1118`. A detection does not prove that remediation succeeded; a failed action needs follow-up verification on the endpoint.
4. For `5001` and `5007`, identify the changed setting and actor/context where available. Check Defender operational history, Windows Security logs, endpoint process telemetry, change tickets, Group Policy/MDM, and administrator activity.
5. Scope the threat across other endpoints using threat name, hash/path (if available), user, and time. Preserve relevant evidence before cleanup if incident-response policy requires it.

## 2. Windows Firewall Monitoring

### Enable text-file logging

Run in elevated PowerShell on the Windows endpoint:

```powershell
Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogAllowed True
```

This enables logging of both blocked and allowed connections for all three firewall profiles. The default log path is:

```text
C:\Windows\System32\LogFiles\Firewall\pfirewall.log
```

`pfirewall.log` is a line-oriented text log. It commonly records fields such as date/time, action (`DROP` or `ALLOW`), protocol, source address/port, destination address/port, and TCP flags, depending on the configured log format. It is useful for connection-level evidence and can record traffic without a corresponding event-channel alert for every flow. The file is not inherently structured JSON; do not assume Wazuh extracts source/destination fields unless a decoder/rule is configured and verified.

### Firewall text log versus event channel

| Source | What it represents | Strengths and limitations |
| --- | --- | --- |
| `pfirewall.log` | Text records of allowed and blocked network connections, commonly represented as `ALLOW`/`DROP` plus addresses, ports, and protocol | Useful for reviewing connection tuples and repeated traffic. This is text input; Wazuh may retain it as `full_log` without structured IP/port fields unless parsing is configured. |
| `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` | Windows Firewall platform/policy events from the event channel | Carries event IDs and Windows event metadata/context. It is not a one-for-one record of every packet/connection in the text log. The event schema and event coverage depend on Windows configuration/version. |

Collect both where practical: the event channel helps explain firewall policy or state changes, while the text log provides flow-oriented records. Avoid treating either stream alone as complete network telemetry.

### Collect the firewall sources

Add these blocks to the agent configuration:

```xml
<localfile>
  <location>%WINDIR%\System32\LogFiles\Firewall\pfirewall.log</location>
  <log_format>syslog</log_format>
</localfile>

<localfile>
  <location>Microsoft-Windows-Windows Firewall With Advanced Security/Firewall</location>
  <log_format>eventchannel</log_format>
</localfile>
```

The `syslog` format here is the requested line-oriented collector format; the firewall file is not a conventional RFC syslog feed. Verify ingestion and decoding in your Wazuh version. If parsing is needed, create and test a custom decoder/rule against representative log lines before relying on structured fields.

## 3. Agent Configuration

Open `C:\Program Files (x86)\ossec-agent\ossec.conf` as an administrator. Keep the existing `<ossec_config>` root and existing manager, registration, and other settings. Insert the three `<localfile>` blocks below **inside** the existing `<ossec_config>` element, alongside other top-level configuration sections. Do not add a second root element or replace the existing file.

```xml
<!-- Microsoft Defender Antivirus Operational events -->
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>

<!-- Windows Defender Firewall text connection log -->
<localfile>
  <location>%WINDIR%\System32\LogFiles\Firewall\pfirewall.log</location>
  <log_format>syslog</log_format>
</localfile>

<!-- Windows Defender Firewall policy/platform events -->
<localfile>
  <location>Microsoft-Windows-Windows Firewall With Advanced Security/Firewall</location>
  <log_format>eventchannel</log_format>
</localfile>
```

If an equivalent collection block already exists, edit that block instead of duplicating it. Back up the file and preserve valid XML. Save the file, then restart and verify the agent from an elevated PowerShell session:

```powershell
Restart-Service -Name WazuhSvc
Get-Service -Name WazuhSvc
```

The service should report `Running`. If the service fails to start, inspect the agent log at `C:\Program Files (x86)\ossec-agent\ossec.log` for configuration or channel access errors. Confirm the endpoint is active in **Wazuh Dashboard > Agents**, then generate a test event and search the correct index/time range.

## 4. Safe, Controlled Lab Scenarios

### Scenario A — Defender detection with EICAR

Use only the official [EICAR anti-malware test file](https://www.eicar.org/download-anti-malware-testfile/), which is designed to test antivirus response and is not live malware. Use an isolated, disposable lab endpoint. Defender may block the download or creation, quarantine/delete the file, or report it during a scan depending on configuration and timing. Do not disable real-time protection to force the test.

1. Confirm the agent is connected and the Defender channel block is active.
2. Use the official EICAR test-file procedure in the isolated endpoint. Record the UTC/local test time and endpoint name. If Defender blocks creation immediately, that is a valid result; do not repeatedly bypass protection.
3. Search Defender Operational events for `1116`, then correlate with `1117` (action taken) or `1118` (action failed). Check Microsoft Defender Protection History and the file's actual state.

**SOC analysis:** `1116` indicates a detection, not a compromise by itself. `1117` indicates an action was taken, but confirm the action/result and that the test file is no longer accessible. `1118` means the attempted remediation failed and should be treated as unresolved. Review threat/resource details, user context, nearby process/network events, Defender status, and any matching detections on other lab agents. For a genuine threat, isolate the host if warranted, preserve evidence, contain/remove the artifact using approved tooling, and verify a full scan and healthy protection state. For EICAR, document the expected test and close it as a validation event after confirming cleanup.

### Scenario B — Block inbound TCP/4444

Use two isolated lab machines on a network you control. On the Windows endpoint, create an inbound block rule from elevated PowerShell:

```powershell
New-NetFirewallRule -DisplayName "Wazuh Lab Block TCP 4444" `
  -Direction Inbound -Protocol TCP -LocalPort 4444 -Action Block -Profile Domain,Private,Public
```

Ensure the firewall profile has blocked logging enabled as shown above. From the second lab machine, attempt a TCP connection to the endpoint's lab IP on port 4444 (for example, use `Test-NetConnection <endpoint-lab-ip> -Port 4444`). A listening service is not required to observe a firewall drop if the firewall blocks the inbound attempt, though network routing and profile selection must be correct.

On the Windows endpoint, inspect new lines in `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`. Find a `DROP` entry whose protocol, source address/port, and destination address/port match the test. In Wazuh Discover, scope to the endpoint and time window, then query `full_log` for `DROP` or search for the lab source/destination IP. If a decoder is installed, filter its parsed action/IP/port fields instead. Confirm the data reached the manager; a local log entry alone does not prove successful Wazuh ingestion.

**SOC analysis:** The source IP is the connecting lab machine; the destination port is `4444` on the monitored endpoint. A matching `DROP` demonstrates a blocked attempt, not a successful connection or compromise. Check the Windows rule/profile, repeated attempts, source ownership, host firewall events, and any endpoint process or network evidence. If unexpected, identify and stop the source activity, preserve relevant logs, and verify no alternate allowed path. Remove the temporary rule after the exercise:

```powershell
Remove-NetFirewallRule -DisplayName "Wazuh Lab Block TCP 4444"
```

### Scenario C — Wazuh FIM file modification

Configure Wazuh File Integrity Monitoring to watch a dedicated lab file or directory, then modify a harmless test file (for example, add a timestamp line) and observe the resulting FIM alert. Wazuh FIM is configured on the manager/agent according to the deployment model; do not monitor or alter sensitive production files for this exercise. Confirm the configured path is actually monitored and that the expected baseline/scan has completed.

**SOC analysis:** Inspect the FIM alert and its rule description, `agent.name`, file path, event time, and available old/new hashes, size, owner, or permissions. Identify the user/process responsible using Windows Security auditing, Sysmon/EDR, change records, and nearby endpoint events. Determine whether the change was authorized and whether content was added, removed, or replaced. A file-change alert alone does not prove malicious activity. For an unauthorized change, preserve a copy and hashes, contain the endpoint if impact warrants, restore from a trusted source, and investigate the process and scope. For the lab edit, document the expected change and confirm the resulting alert.

## 5. Wazuh Dashboard / Discover Queries

In **Explore > Discover**, select the relevant Wazuh alert index (commonly `wazuh-alerts-*`). To examine collected events that did not trigger alert rules, use the archives index if archives are enabled (commonly `wazuh-archives-*`). Set a narrow time range and filter to the lab endpoint first. These examples use Lucene-style field queries; dashboard versions and selected index patterns may vary.

| Investigation | Example query |
| --- | --- |
| Defender malware detection | `agent.name:"WIN-LAB-01" AND data.win.system.eventID:1116` |
| Defender remediation | `agent.name:"WIN-LAB-01" AND (data.win.system.eventID:1117 OR data.win.system.eventID:1118)` |
| Defender configuration changes | `agent.name:"WIN-LAB-01" AND data.win.system.eventID:5007` |
| Defender real-time protection disabled | `agent.name:"WIN-LAB-01" AND data.win.system.eventID:5001` |
| Firewall DROP text-log records | `agent.name:"WIN-LAB-01" AND full_log:*DROP*` |
| Firewall ALLOW text-log records | `agent.name:"WIN-LAB-01" AND full_log:*ALLOW*` |
| RDP (TCP/3389) connection evidence | `agent.name:"WIN-LAB-01" AND full_log:*3389*` |
| Suspicious outbound-traffic triage | `agent.name:"WIN-LAB-01" AND full_log:*ALLOW*` |

Replace `WIN-LAB-01` with the actual agent name. The last two are broad triage searches, not detections: refine with the test time, destination/source IP, direction, and approved baseline. For inbound RDP, the endpoint generally appears as the destination and port `3389`; `pfirewall.log` has columns whose direction must be interpreted from the actual record. Outbound investigations should identify remote destination IP/port and process/user context where other telemetry provides it.

**Field caveat:** Event-channel data commonly exposes fields such as `data.win.system.eventID`, while rules may expose `rule.id`, `rule.description`, and `full_log`. Actual field names and whether `eventID` is stored as a number or string depend on the decoder, Wazuh version, and index mapping. Try `data.win.system.eventID:"1116"` or inspect a raw event if the numeric form returns no results. Firewall text records may appear only in `full_log`; do not assume structured source/destination IP or port fields exist until verified. Use Discover's field list and inspect raw JSON, then adjust queries to fields present in your index.

If no results appear, check the time picker, index pattern, agent name, agent connectivity, archive configuration, and `ossec.log`. Also confirm that the event occurred after collection began; a newly added localfile block may not backfill older log data.

## 6. SOC Triage Summary

| Scenario / signal | What happened and what to inspect | Relevant network/file context | Impact and response |
| --- | --- | --- | --- |
| Defender `1116` | Defender detected a threat; inspect event message/data, threat name, detection source, and resource path. Correlate `1117`/`1118` and Defender Protection History. | A file path/resource and user are more relevant than an IP; check nearby process/network events for related activity. | Detection alone is not proof of execution or compromise. Verify quarantine/removal, scan, scope, and protection health; contain and investigate if it is a real threat. |
| Defender `1117` / `1118` | `1117` reports an action; `1118` reports failed remediation. Confirm exact action/result and artifact state. | Review the affected resource, account, and any related network/process evidence. | Successful action still needs verification. Failed remediation is unresolved: preserve evidence, contain as appropriate, remediate, and validate. |
| Defender `5001` / `5007` | Protection was disabled or a Defender setting changed. Inspect old/new values, actor/context if present, and nearby administrative/process activity. | Check endpoint/user and change source; network indicators are only relevant if correlated activity exists. | May be authorized policy administration or defense evasion. Validate against change control, restore required protection, and investigate unauthorized changes. |
| Firewall text `DROP` | A connection attempt was blocked. Inspect full log line, timestamp, action, protocol, source and destination tuple, and matching rule/profile. | Source IP identifies the initiator; destination IP/port identifies the targeted endpoint/service (for this lab, TCP/4444). | A drop proves a blocked attempt only. It does not prove a successful session or compromise. Assess repetition/intent, verify no alternate allowed connection, and escalate only with corroborating evidence. |
| Firewall text `ALLOW` | A connection matched an allow decision. Confirm the complete tuple, profile, service, direction, and whether an application accepted the connection. | For inbound RDP, investigate source IP and destination TCP/3389. For outbound traffic, examine remote destination IP/port. | An allow record is not proof of authentication or compromise. Correlate with Security log logon events, RDP operational logs, process telemetry, and user activity. Block or isolate only when context supports it. |
| FIM modification | A monitored file changed. Inspect path, hashes/metadata, event type, actor/process, and baseline. | File path and process/user are central; network context can help if the modifying process retrieved content remotely. | An alert is not proof of maliciousness. Validate authorization, preserve hashes/copy, scope related changes, then restore or contain based on impact. |

For any suspected incident, preserve timestamps and raw records, correlate endpoint telemetry with identity and network sources, determine scope, and document the rationale for containment. Distinguish attempted/blocked activity from an established connection, successful authentication, execution, or confirmed compromise.

## 7. Suggested Repository Structure

```text
.
├── README.md                    # Setup, validation, and SOC investigation guide
├── config/
│   └── ossec-localfile.xml      # Optional copyable localfile snippets (not a full ossec.conf)
├── rules/
│   └── local_rules.xml          # Optional custom decoders/rules for parsed firewall logs
├── screenshots/
│   └── .gitkeep                 # Optional sanitized dashboard evidence
└── docs/
    └── test-results.md          # Optional lab observations and timestamps
```

Do not commit agent keys, manager credentials, private IP/host details from a real environment, malware samples, or unredacted security logs. Keep exported evidence sanitized.

## References

- [Wazuh: Windows Defender logs collection](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html)
- [Wazuh: `localfile` configuration reference](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
- [Wazuh: Windows event log collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html)
- [EICAR: Anti-malware test file](https://www.eicar.org/download-anti-malware-testfile/)
- [Microsoft: Windows Firewall with Advanced Security](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/)
