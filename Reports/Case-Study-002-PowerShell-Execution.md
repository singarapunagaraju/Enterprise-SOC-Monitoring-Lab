# Case Study 002: PowerShell Execution Detection

## 1. Incident Overview

| Field | Details |
|---|---|
| Case ID | SOC-002 |
| Incident Name | PowerShell Execution Detection |
| Environment | Windows Home Lab |
| Log Sources | Sysmon, PowerShell Operational |
| Investigation Date | 14 December 2026 |
| Severity | Informational |
| Classification | Likely Benign – Authorized Lab Activity |
| Status | Closed |

## 2. Objective

The objective of this investigation was to detect and analyse PowerShell execution using Windows event logs and Sysmon telemetry.

A harmless PowerShell script was created and executed in a controlled home lab environment.

### Test Script

```powershell
Write-Output 'SOC Lab PowerShell test 002'
```

The script was designed only to generate security monitoring events.

## 3. Log Sources and Event IDs

| Event ID | Log Source | Description |
|---|---|---|
| 1 | Sysmon | Process Creation |
| 11 | Sysmon | File Creation |
| 4104 | PowerShell Operational | Script Block Logging |

## 4. Investigation Findings

### Finding 1: PowerShell Process Creation

**Source:** Sysmon  
**Event ID:** 1

Observations:
- A Windows PowerShell process was created.
- The parent process was Windows Explorer.
- The process ran with High integrity level.
- The executable was identified as Windows PowerShell 5.1.

**Analysis:**

The event confirmed that a PowerShell process was launched. This was consistent with the authorised lab activity.

### Finding 2: PowerShell Script File Creation

**Source:** Sysmon  
**Event ID:** 11

Observations:
- A PowerShell script file was created.
- The creating process was identified as PowerShell.
- The file creation was also reflected in PowerShell Script Block Logging.

**Analysis:**

The telemetry confirmed the creation of the test script file.

### Finding 3: PowerShell Script Block Logging

**Source:** Microsoft-Windows-PowerShell/Operational  
**Event ID:** 4104

The investigation identified the following activities:

- A command used to create the test script.
- A command invoking the test script.
- A temporary PowerShell execution policy bypass command.
- The actual test script content in an earlier PowerShell session.

**Analysis:**

PowerShell Script Block Logging provided visibility into commands and script content.

The actual script content was confirmed in the earlier session. In the newer session, the invocation was recorded, but the corresponding script content could not be located.

## 5. Event Correlation

Two PowerShell sessions were investigated.

| Evidence | Earlier Session | Newer Session |
|---|---|---|
| Sysmon Event ID 1 | Not confirmed | Confirmed |
| Sysmon Event ID 11 | Confirmed | Not confirmed |
| PowerShell Event ID 4104 | Confirmed | Confirmed |
| Script invocation | Confirmed | Confirmed |
| Actual script content | Confirmed | Not confirmed |

**Correlation assessment:**

Process IDs and timestamps were used to associate events belonging to the same PowerShell process.

The available evidence supports PowerShell process execution and script invocation. However, complete end-to-end correlation of the newer session's script content was not established.

## 6. MITRE ATT&CK Mapping

| Technique ID | Technique | Observation |
|---|---|---|
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell was used to invoke a script. |

**Note:** ATT&CK mapping identifies observed behaviour and does not independently indicate malicious activity.

## 7. Security Assessment

**Final Classification: Likely Benign – Authorized Lab Activity**

Justification:

- The PowerShell activity was intentionally generated for a controlled lab exercise.
- The test script contained a harmless output command.
- The observed activity was consistent with the authorised test procedure.
- No evidence in the collected telemetry established malicious intent.

The temporary execution policy bypass was also performed as part of the lab exercise.

## 8. Evidence Limitations

- Script content was captured in the earlier PowerShell session.
- The corresponding script content was not located in the newer session.
- Complete correlation between the newer process creation event and the actual script content could not be established.
- This investigation was limited to the events collected for this lab exercise.

## 9. Recommendations

1. Monitor PowerShell process creation using Sysmon Event ID 1.
2. Enable PowerShell Script Block Logging.
3. Monitor Event ID 4104 for suspicious commands and script content.
4. Investigate unexpected execution policy changes.
5. Correlate process activity with file and network events.
6. Validate missing or incomplete telemetry before closing an investigation.

## 10. Conclusion

This investigation demonstrated how Sysmon and Windows PowerShell Operational logs can provide visibility into PowerShell execution.

The exercise provided practical experience in:

- Windows process monitoring.
- Script execution detection.
- PowerShell Script Block Logging.
- Event correlation.
- MITRE ATT&CK mapping.
- Evidence-based incident classification.

**Final Assessment:** Likely Benign – Authorized Lab Activity.

**Investigation Status:** Closed – Controlled Home Lab Exercise.

---

*Disclaimer: This report documents a controlled educational home lab exercise. It does not represent a production environment or a real-world security incident.*
