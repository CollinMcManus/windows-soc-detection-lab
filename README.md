# Windows SOC Detection Lab

A hands-on security operations lab that collects Windows endpoint telemetry in Splunk, detects encoded PowerShell execution, triggers a scheduled alert, and documents the resulting investigation from detection through closure.

## Project outcome

This project demonstrates an end-to-end SOC workflow:

1. Built an isolated Windows and Ubuntu environment in VMware Workstation.
2. Collected Windows Security, PowerShell, Defender, and Sysmon telemetry.
3. Normalized events in Splunk using supported technology add-ons.
4. Developed a behavioral detection for encoded PowerShell.
5. Converted the detection into a scheduled alert.
6. Generated a controlled validation event.
7. Correlated Sysmon, Security, and PowerShell logs.
8. Decoded the command, scoped related activity, assessed impact, and closed the case.

| Result | Value |
| --- | --- |
| Detection | Encoded PowerShell execution |
| MITRE ATT&CK | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) |
| Detection severity | Medium |
| Correlated events | Sysmon 1, Security 4688, PowerShell 4104 |
| Disposition | Benign positive — authorized lab simulation |
| Final status | Closed |

## Architecture

```mermaid
flowchart LR
    A["Windows 11 endpoint"] -->|"Universal Forwarder / TCP 9997"| B["Splunk Enterprise on Ubuntu"]
    B --> C["SPL detection and scheduled alert"]
    C --> D["SOC triage and investigation"]
```

## Lab environment

| Component | Purpose |
| --- | --- |
| VMware Workstation | Isolated virtualization platform |
| Ubuntu Server 24.04 LTS | Splunk Enterprise server |
| Windows Enterprise Evaluation (build 26200) | Monitored endpoint |
| Splunk Universal Forwarder | Endpoint log forwarding |
| Sysmon 15.21 | Detailed endpoint telemetry |
| Splunk Add-on for Sysmon 5.0.1 | Sysmon field extraction |
| Splunk Add-on for Microsoft Windows 10.1.2 | Windows event normalization |

### Collected log sources

- Windows Security
- Windows System and Application
- Microsoft-Windows-Sysmon/Operational
- Microsoft-Windows-PowerShell/Operational
- Microsoft-Windows-Windows Defender/Operational
- Microsoft-Windows-TaskScheduler/Operational

## Detection engineering

The detection searches Sysmon process-creation events for Windows PowerShell or PowerShell 7 launched with the `-EncodedCommand` or `-enc` parameter.

```spl
index=windows
source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1
(Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
(CommandLine="*-EncodedCommand *" OR CommandLine="*-enc *")
| eval DetectionReason=case(
    like(lower(CommandLine),"%-encodedcommand %"),"PowerShell -EncodedCommand",
    like(lower(CommandLine),"%-enc %"),"PowerShell -enc"
  )
| table _time host User EventCode Image ParentImage CommandLine ProcessId ParentProcessId ProcessGuid DetectionReason
| sort 0 - _time
```

The production-ready query and engineering notes are available here:

- [Detection SPL](detections/01-encoded-powershell-detection.spl)
- [Detection documentation](detections/T1059.001-encoded-powershell.md)

## Detection result

The controlled test produced a Sysmon Event ID 1 with the expected image, command line, user, parent image, and process identifiers.

![Encoded PowerShell detection result](docs/screenshots/07-encoded-powershell-detection.png)

## Alert validation

The search was converted into the scheduled alert **SOC - Encoded PowerShell Execution**. The test event successfully generated a Medium-severity triggered alert.

![Triggered encoded PowerShell alert](docs/screenshots/08-encoded-powershell-alert-triggered.png)

## Investigation

The alert was investigated by correlating three independent telemetry sources:

| Event ID | Source | Investigative value |
| ---: | --- | --- |
| 4104 | PowerShell Operational | Revealed the decoded script-block content |
| 4688 | Windows Security | Confirmed new-process creation and account context |
| 1 | Sysmon | Confirmed process lineage, command line, and Process GUID |

The decoded payload was:

```powershell
Add-Content -Path "C:\SOC-Lab\Artifacts\T1059.001-alert-validation.txt" -Value "SOC-LAB alert validation"
```

Process-GUID scoping returned 13 related Sysmon events, including expected module loads and temporary PowerShell artifacts. No associated Sysmon network-connection or DNS-query events were found. There was no evidence of persistence, credential access, privilege escalation, lateral movement, or data exfiltration.

![Encoded PowerShell investigation timeline](docs/screenshots/09-encoded-powershell-investigation-timeline.png)

The completed case report is available at [SOC-LAB-001 — Encoded PowerShell Execution](investigations/SOC-LAB-001-Encoded-PowerShell.md).

## Repository structure

```text
windows-soc-detection-lab/
├── README.md
├── detections/
│   ├── 01-encoded-powershell-detection.spl
│   └── T1059.001-encoded-powershell.md
├── investigations/
│   └── SOC-LAB-001-Encoded-PowerShell.md
└── docs/
    ├── lab-build.md
    ├── evidence-index.md
    └── screenshots/
```

## Skills demonstrated

- Windows endpoint telemetry collection
- Splunk administration and data onboarding
- Sysmon deployment and validation
- SPL development and field validation
- Behavioral detection engineering
- Scheduled-alert configuration
- Windows event-log correlation
- PowerShell command decoding
- Process and artifact scoping
- MITRE ATT&CK mapping
- Incident classification and reporting

## Supporting documentation

- [Lab build and validation notes](docs/lab-build.md)
- [Evidence index](docs/evidence-index.md)
- [Completed incident report](investigations/SOC-LAB-001-Encoded-PowerShell.md)

## Future improvements

- Expand parameter matching to additional PowerShell encoded-command abbreviations.
- Detect PowerShell execution through `System.Management.Automation`.
- Add risk scoring based on parent process, account, host role, and network activity.
- Build detections for password spraying, scheduled-task persistence, and suspicious account creation.
- Create a dashboard summarizing alert volume and endpoint activity.

## Safety

All activity was performed in an isolated, personally controlled lab. The encoded PowerShell payload only appended a validation string to a local text file.
