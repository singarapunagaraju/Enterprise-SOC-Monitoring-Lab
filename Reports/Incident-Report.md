# SOC Incident Investigation Report – Case 001

## 1. Case Information

| Field | Details |
|---|---|
| Case ID | SOC-2026-001 |
| Investigation Type | Process Execution Analysis |
| Operating System | Windows 11 |
| Log Source | Microsoft Sysmon |
| Event ID | 1 – Process Creation |
| Classification | Likely Benign |
| Environment | Personal SOC Home Lab |
| Status | Closed – Preliminary Assessment |

## 2. Executive Summary

A Sysmon Event ID 1 event recorded the execution of a Microsoft Edge Update process on a Windows endpoint.

The process was investigated to determine whether the activity was consistent with legitimate software execution or potentially malicious behavior.

Digital signature verification and SHA256 hash comparison were performed. Both checks passed, supporting a preliminary classification of likely benign activity.

## 3. Process Details

| Field | Observation |
|---|---|
| Process Name | MicrosoftEdgeUpdate.exe |
| Executable | Microsoft Edge Update component |
| Product | Microsoft Edge Update |
| Publisher | Microsoft Corporation |
| Process ID | Redacted |
| Parent Process | svchost.exe |
| Parent Process ID | Redacted |
| Execution Account | NT AUTHORITY\SYSTEM |
| Integrity Level | System |
| MITRE Rule Label | T1083 |

## 4. Command-Line Analysis

The process command line indicated an update operation initiated through a scheduled task.

The parent process was associated with the Windows Task Scheduler service.

Assessment: The observed execution pattern was consistent with scheduled software update activity.

## 5. Digital Signature Verification

PowerShell command:

`Get-AuthenticodeSignature "<executable-path>" | Format-List Status, SignerCertificate`

Result:

- Signature Status: Valid
- Publisher: Microsoft Corporation
- Certificate Issuer: Microsoft Code Signing PCA 2024

Assessment: Windows successfully validated the executable's digital signature.

## 6. SHA256 Hash Verification

PowerShell command:

`Get-FileHash "<executable-path>" -Algorithm SHA256`

Result:

- Algorithm: SHA256
- Hash comparison: Exact match between the Sysmon event and the locally calculated hash.
- Actual hash value: Redacted.

Assessment: The executable's hash matched the value recorded when the process was created.

## 7. MITRE ATT&CK Analysis

Sysmon Rule Label:

- Technique ID: T1083
- Technique Name: File and Directory Discovery

Important: A MITRE ATT&CK label in a Sysmon event does not independently prove malicious activity. Additional behavioral evidence is necessary to establish whether an attacker performed this technique.

## 8. Investigation Findings

1. The executable was identified as a Microsoft Edge Update component.
2. The digital signature was valid.
3. The publisher was Microsoft Corporation.
4. The SHA256 hash matched the Sysmon event.
5. The parent process was associated with Windows Task Scheduler.
6. The command line was consistent with scheduled updater activity.

## 9. Final Assessment

**Classification: LIKELY BENIGN**

The available evidence supports legitimate Microsoft Edge Update activity.

No definitive evidence of malicious execution was identified during this investigation.

This conclusion is limited to the event and evidence examined. It does not establish that the entire endpoint is free from malware.

## 10. Skills Demonstrated

- Windows Event Log Analysis
- Sysmon Event ID 1 Investigation
- Process Execution Analysis
- Parent-Child Process Investigation
- PowerShell Digital Signature Verification
- SHA256 Hash Verification
- MITRE ATT&CK Mapping
- Security Event Documentation

## 11. Tools Used

- Windows 11
- Microsoft Sysmon
- Windows Event Viewer
- Windows PowerShell
- SHA256 File Hashing
- MITRE ATT&CK Framework

## 12. Project Disclaimer

This investigation was conducted in a personal cybersecurity home lab for educational and portfolio purposes.

All identifying endpoint information and sensitive technical identifiers have been redacted.

The findings represent a practical lab investigation and should not be interpreted as evidence of production enterprise SOC experience.
