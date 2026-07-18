# Lab Build and Validation Notes

## Objective

Build an isolated environment capable of collecting detailed Windows endpoint telemetry, detecting suspicious behavior in Splunk, triggering alerts, and supporting documented SOC investigations.

## Components

| System | Configuration | Role |
| --- | --- | --- |
| SOC-SPLUNK | Ubuntu Server 24.04 LTS | Splunk Enterprise search and indexing |
| WIN-ENDPOINT01 | Windows Enterprise Evaluation, build 26200 | Monitored endpoint |
| VMware Workstation | NAT-based virtual network | Hypervisor and lab isolation |

## Implementation summary

1. Created the Ubuntu server and Windows endpoint virtual machines.
2. Installed Splunk Enterprise on the Ubuntu server.
3. Enabled the Splunk receiving port for Universal Forwarder traffic.
4. Installed the Splunk Universal Forwarder on the Windows endpoint.
5. Installed Sysmon with a lab-appropriate configuration.
6. Forwarded Windows Security, System, Application, PowerShell, Defender, Task Scheduler, and Sysmon Operational logs.
7. Installed the Splunk Add-on for Sysmon and Splunk Add-on for Microsoft Windows.
8. Validated event ingestion and search-time field extraction.
9. Created a clean snapshot before testing and a detection milestone snapshot after alert validation.

## Telemetry validation

### Confirm source ingestion

```spl
index=windows
| stats count by host source sourcetype
| sort - count
```

Expected result: `WIN-ENDPOINT01` returns events from Security, Sysmon, PowerShell, and other configured Windows channels.

### Confirm Sysmon process fields

```spl
index=windows host=WIN-ENDPOINT01
source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1
| table _time host User Image CommandLine ParentImage ProcessId ParentProcessId ProcessGuid
| head 10
```

Expected result: process-creation rows contain usable image, command-line, user, parent, and process identifier fields.

### Confirm PowerShell script-block logging

```spl
index=windows host=WIN-ENDPOINT01
source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"
EventCode=4104
| table _time host EventCode ScriptBlockText Message
| sort 0 - _time
```

Expected result: PowerShell script blocks are searchable and can reveal decoded command content.

## Investigation data sources

| Source | Important events |
| --- | --- |
| Sysmon Operational | 1 process create, 3 network connect, 11 file create, 13 registry value set, 22 DNS query |
| Windows Security | 4688 new process, 4624 successful logon, 4625 failed logon |
| PowerShell Operational | 4104 script-block logging |
| Task Scheduler Operational | Task registration and execution activity |
| Windows Defender Operational | Detection and remediation activity |

## Snapshot strategy

| Snapshot | Purpose |
| --- | --- |
| 01 - Clean Windows | Recoverable Windows baseline |
| 03 - Logging and Forwarder | Working endpoint telemetry configuration |
| 04 - Encoded PowerShell Detection | Validated detection and alert milestone |

Snapshots are recovery points and are not included as portfolio screenshots because they do not add meaningful analytical evidence.

## Security notes

- The lab uses private virtual networking.
- No production endpoints or accounts are involved.
- Test payloads are intentionally harmless.
- Credentials, license files, private keys, and VM images should never be committed to GitHub.
