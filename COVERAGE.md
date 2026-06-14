# ATT&CK Coverage

**13 rules** across **9 tactics**.

## By tactic

| Tactic | Rules |
|--------|-------|
| Execution | 4 |
| Credential Access | 2 |
| Defense Evasion | 2 |
| Initial Access | 2 |
| Persistence | 2 |
| Discovery | 1 |
| Command and Control | 1 |
| Exfiltration | 1 |
| Lateral Movement | 1 |

## All rules

| Rule | Tactic | Technique | Severity |
|------|--------|-----------|----------|
| LSASS Memory Dump via Comsvcs MiniDump | Credential Access | T1003.001 | high |
| Suspicious Process Accessing LSASS | Credential Access | T1003.001 | high |
| Windows Event Log Cleared | Defense Evasion | T1070.001 | high |
| Attempt to Disable Microsoft Defender | Defense Evasion | T1562.001 | high |
| Active Directory Reconnaissance Commands | Discovery | T1087.002 | medium |
| Certutil Used to Download Remote File | Command and Control | T1105 | high |
| Encoded PowerShell Command Execution | Execution | T1059.001 | medium |
| Office Application Spawning Command Interpreter | Execution, Initial Access | T1059, T1566.001 | high |
| Possible DNS Tunneling via High Query Volume | Exfiltration | T1048 | medium |
| High-Risk Email Attachment Delivered | Initial Access | T1566.001 | medium |
| PsExec-Style Service Creation | Execution, Lateral Movement | T1021.002, T1569.002 | high |
| Persistence via Registry Run Key | Persistence | T1547.001 | medium |
| Suspicious Scheduled Task Creation | Execution, Persistence | T1053.005 | medium |

