# Evidence Index

The repository retains setup and investigation evidence while keeping the main README focused on the strongest analytical screenshots.

| File | Purpose | README display |
| --- | --- | --- |
| `01-ubuntu-server-baseline.png` | Confirms server hostname, address, memory, and storage baseline | No |
| `02-splunk-web-operational.png` | Confirms that Splunk Enterprise is operational | No |
| `03-windows-endpoint-baseline.png` | Confirms endpoint identity, OS build, address, and connectivity to TCP 9997 | No |
| `04-sysmon-process-creation.png` | Confirms the Sysmon service and local Event ID 1 telemetry | No |
| `05-windows-log-ingestion.png` | Confirms multiple Windows event channels are reaching Splunk | Supporting link only |
| `06-sysmon-field-extraction.png` | Confirms important Sysmon fields are parsed correctly | Supporting link only |
| `07-encoded-powershell-detection.png` | Shows the detection query and matching event | Yes |
| `08-encoded-powershell-alert-triggered.png` | Shows the scheduled alert firing | Yes |
| `09-encoded-powershell-investigation-timeline.png` | Shows correlated 4104, 4688, and Sysmon 1 events | Yes |
| `10-process-guid-scoping.png` | Shows activity scoped to the detected Process GUID | No |

## Supporting screenshots

- [Ubuntu server baseline](screenshots/01-ubuntu-server-baseline.png)
- [Splunk Web operational](screenshots/02-splunk-web-operational.png)
- [Windows endpoint baseline](screenshots/03-windows-endpoint-baseline.png)
- [Sysmon process-creation validation](screenshots/04-sysmon-process-creation.png)
- [Windows log ingestion](screenshots/05-windows-log-ingestion.png)
- [Sysmon field extraction](screenshots/06-sysmon-field-extraction.png)
- [Process-GUID scoping](screenshots/10-process-guid-scoping.png)

## Screenshot handling

- Screenshots contain no passwords, API keys, public IP addresses, or license data.
- The lab username and private VMware address are non-production values.
- Cropping preserves the search, time range, important fields, and results needed to support each claim.
