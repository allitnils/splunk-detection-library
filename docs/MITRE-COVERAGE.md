# MITRE ATT&CK Coverage

Generated from detection library — update this file when adding new detections.

## Coverage map

| ID | Name | Tactic | Technique | Subtechnique | Severity | Status |
|---|---|---|---|---|---|---|
| DET-001 | Brute Force Authentication | Initial Access | T1110 | T1110.001 | High | Production |
| DET-002 | Impossible Travel Login | Initial Access | T1078 | T1078.004 | Critical | Production |
| DET-010 | Encoded PowerShell Execution | Execution | T1059 | T1059.001 | High | Production |
| DET-011 | Living-off-the-Land Binary Abuse | Execution | T1218 | — | High | Production |
| DET-020 | New User Added to Local Admins | Persistence | T1098 | — | Critical | Production |
| DET-021 | Suspicious Scheduled Task Created | Persistence | T1053 | T1053.005 | High | Production |
| DET-030 | Token Impersonation via Secondary Logon | Privilege Escalation | T1134 | T1134.001 | High | Production |
| DET-040 | LSASS Memory Dump Attempt | Credential Access | T1003 | T1003.001 | Critical | Production |
| DET-050 | PsExec-Like Lateral Movement | Lateral Movement | T1570 | — | High | Production |
| DET-060 | DNS Exfiltration via Anomalous Queries | Exfiltration | T1048 | T1048.003 | Medium | Production |

## Tactic coverage summary

| Tactic | Detections | Critical | High | Medium |
|---|---|---|---|---|
| Initial Access | 2 | 1 | 1 | 0 |
| Execution | 2 | 0 | 2 | 0 |
| Persistence | 2 | 1 | 1 | 0 |
| Privilege Escalation | 1 | 0 | 1 | 0 |
| Defense Evasion | 0 | 0 | 0 | 0 |
| Credential Access | 1 | 1 | 0 | 0 |
| Lateral Movement | 1 | 0 | 1 | 0 |
| Exfiltration | 1 | 0 | 0 | 1 |
| **Total** | **10** | **3** | **6** | **1** |

## Coverage gaps (priority areas to add)

| Tactic | Suggested detections |
|---|---|
| Defense Evasion | Timestomping (T1070.006), Log clearing (T1070.001), AMSI bypass (T1562.001) |
| Command & Control | Beacon jitter patterns, HTTP C2 over unusual ports, DNS C2 |
| Collection | Sensitive file access, clipboard monitoring, browser credential access |
| Reconnaissance | Internal port scanning, LDAP enumeration, BloodHound-like AD queries |
