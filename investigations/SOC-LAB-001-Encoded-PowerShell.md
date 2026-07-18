# SOC-LAB-001 — Encoded PowerShell Execution

| Field | Value |
| --- | --- |
| Incident ID | SOC-LAB-001 |
| Detection | SOC - Encoded PowerShell Execution |
| Detection severity | Medium |
| Final severity | Informational |
| Status | Closed |
| Classification | Benign positive — authorized lab simulation |
| Host | WIN-ENDPOINT01 |
| User | WIN-ENDPOINT01\labuser |
| MITRE ATT&CK | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) |
| Tactic | Execution |
| Analyst | Collin McManus |
| Investigation date | 2026-07-18 |

## Executive summary

On July 18, 2026, the scheduled alert **SOC - Encoded PowerShell Execution** identified PowerShell running with the `-EncodedCommand` argument on `WIN-ENDPOINT01`. The activity was correlated across Sysmon process creation (Event ID 1), Windows Security process creation (Event ID 4688), and PowerShell script-block logging (Event ID 4104).

The encoded command decoded to an `Add-Content` operation that wrote a known validation string to a lab artifact file. Process-level scoping found expected PowerShell runtime activity and no associated network or DNS events. The detection correctly identified the suspicious technique, but the execution was an authorized lab test with no harmful impact. The case was closed as a benign positive.

## Alert details

- Alert time: 2026-07-18 14:45:00 EDT
- Earliest correlated event: 2026-07-18 14:40:22.518
- Alert mode: Scheduled digest
- Trigger condition: At least one matching result
- Technique: Encoded PowerShell execution
- Primary data source: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`
- Supporting data sources: Windows Security and PowerShell Operational logs

## Detection logic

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

The search identifies process-creation events in which Windows PowerShell or PowerShell 7 is launched with a common encoded-command switch.

## Investigation timeline

| Timestamp (EDT) | Source | Event ID | Activity | Key evidence |
| --- | --- | ---: | --- | --- |
| 2026-07-18 14:40:22.518 | PowerShell Operational | 4104 | Script block logged | Parent test script constructed the encoded payload. |
| 2026-07-18 14:40:22.526 | Windows Security | 4688 | New process created | `powershell.exe -NoProfile -EncodedCommand ...` executed as `labuser`. |
| 2026-07-18 14:40:22.542 | Sysmon | 1 | Process created | Confirmed the PowerShell image, user, command line, parent, and Process GUID. |
| 2026-07-18 14:40:23.764 | PowerShell Operational | 4104 | Decoded script block logged | Child PowerShell process executed the decoded `Add-Content` command. |

## Decoded command

```powershell
Add-Content -Path "C:\SOC-Lab\Artifacts\T1059.001-alert-validation.txt" -Value "SOC-LAB alert validation"
```

The command appends the text `SOC-LAB alert validation` to a file created for detection validation. It does not download content, launch another payload, change security controls, or establish persistence.

## Technical analysis

### Process context

- Executable: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- Parent image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- User: `WIN-ENDPOINT01\labuser`
- Process GUID: `{793683ab-c896-6a5b-1e02-000000000c00}`
- Execution arguments: `-NoProfile -EncodedCommand ...`

### Process-guid scoping

The Process GUID was used to scope related Sysmon telemetry. Thirteen events were returned:

| Sysmon Event ID | Count | Meaning | Assessment |
| ---: | ---: | --- | --- |
| 1 | 1 | Process creation | Expected initiating PowerShell process. |
| 7 | 7 | Image loaded | Expected modules loaded by PowerShell. |
| 11 | 2 | File created | PowerShell runtime/profile artifacts. |
| 13 | 1 | Registry value set | Windows Background Activity Moderator execution metadata. |
| 17 | 1 | Named pipe created | Local PowerShell runtime activity; no malicious use identified. |
| 26 | 1 | File delete detected | Cleanup of a temporary PowerShell policy-test file. |

Observed file artifacts included a temporary `__PSScriptPolicyTest_*.ps1` file and `StartupProfileData-NonInteractive`. These are consistent with normal PowerShell startup and execution behavior.

No Sysmon Event ID 3 (network connection) or Event ID 22 (DNS query) was associated with the Process GUID. No evidence of download activity, command-and-control traffic, persistence, privilege escalation, credential access, or lateral movement was found.

The validation file itself was not present as a distinct Sysmon file-creation event in the scoped results. This does not invalidate the finding: `Add-Content` may have modified an existing file, or the active Sysmon configuration may not have logged that write as a new-file event.

## Scope and impact

- Affected host: `WIN-ENDPOINT01`
- Affected account: `WIN-ENDPOINT01\labuser`
- Scope: One PowerShell process and its directly correlated telemetry
- Network activity: None observed
- DNS activity: None observed
- Persistence: None observed
- Data access or exfiltration: None observed
- Business impact: None; controlled validation activity

## MITRE ATT&CK mapping

The behavior maps to **T1059.001 — Command and Scripting Interpreter: PowerShell** under the **Execution** tactic. The mapping is based on the use of PowerShell with an encoded command-line payload. Encoding can obscure command content, although encoding alone does not prove malicious intent.

## Disposition

**True positive for the detected behavior; benign positive for incident disposition.**

The alert operated as designed and detected an encoded PowerShell command. Investigation confirmed that the command was an authorized SOC-lab simulation and that its decoded purpose was limited to writing a validation string to a local artifact file. No containment or remediation was required.

## Detection considerations and tuning

Legitimate administrative tools, endpoint-management platforms, software deployment systems, and automation scripts can use encoded PowerShell. Tuning should be narrow and evidence-based. Suitable suppressions may combine an approved automation account, known parent process, managed host group, signed script, or exact expected command pattern.

Broad exclusions for `powershell.exe`, administrative users, or encoded commands should be avoided because they could hide genuine malicious activity.

Current limitations include abbreviated PowerShell parameters beyond `-enc`, PowerShell execution through `System.Management.Automation` without a `powershell.exe` process, and environments where command-line or script-block logging is disabled. A future version of the detection should cover additional encoded-command abbreviations and correlate PowerShell Operational events directly.

## Recommended analyst response

1. Preserve the alert result and relevant raw events.
2. Decode the command without executing it.
3. Correlate Sysmon Event ID 1, Security Event ID 4688, and PowerShell Event ID 4104.
4. Review the initiating user, host, parent process, child processes, and Process GUID.
5. Scope file, registry, network, and DNS activity around the execution time.
6. Confirm whether the behavior was authorized.
7. If unauthorized or malicious, isolate the host, preserve evidence, disable compromised accounts as appropriate, and remove identified persistence or payloads.

## Evidence retained

- `07-encoded-powershell-detection.png` — detection result
- `08-encoded-powershell-alert-triggered.png` — triggered alert
- `09-encoded-powershell-investigation-timeline.png` — correlated investigation timeline
- `10-process-guid-scoping.png` — Process-GUID activity scope
- `01-encoded-powershell-detection.spl` — reusable SPL detection query
- `T1059.001-alert-validation.txt` — local validation artifact

## Conclusion

The investigation demonstrated a complete SOC workflow: telemetry collection, behavior-based detection, scheduled alerting, multi-source event correlation, payload decoding, process-level scoping, impact assessment, ATT&CK mapping, and documented closure. The alert was accurate, and the activity was safely attributed to an authorized lab validation.
