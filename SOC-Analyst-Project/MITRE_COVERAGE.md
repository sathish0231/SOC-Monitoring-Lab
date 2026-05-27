# 🛡️ MITRE ATT&CK Coverage — SOC Analyst Project

> **Author:** Cipherkrish69x  
> **Last Updated:** 2025-05-26  
> **Framework:** MITRE ATT&CK v14

---

## Coverage Matrix

| Tactic               | Technique ID | Technique Name              | Sigma Rule File              | Severity | Playbook |
|----------------------|--------------|-----------------------------|------------------------------|----------|----------|
| Credential Access    | T1110        | Brute Force                 | brute_force.yml              | 🔴 High  | ✅ Yes   |
| Credential Access    | T1110.001    | Password Guessing           | brute_force.yml              | 🔴 High  | ✅ Yes   |
| Credential Access    | T1110.003    | Password Spraying           | brute_force.yml              | 🔴 High  | ✅ Yes   |
| Defense Evasion      | T1055        | Process Injection           | process_injection.yml        | 🚨 Critical | ❌ Pending |
| Privilege Escalation | T1055.001    | DLL Injection               | process_injection.yml        | 🚨 Critical | ❌ Pending |
| Defense Evasion      | T1055.012    | Process Hollowing           | process_injection.yml        | 🚨 Critical | ❌ Pending |
| Command & Control    | T1071.004    | DNS Application Layer       | suspicious_dns_queries.yml   | 🟠 Medium | ❌ Pending |
| Impact               | T1486        | Data Encrypted for Impact   | ransomware_detection.yml     | 🚨 Critical | ❌ Pending |
| Impact               | T1490        | Inhibit System Recovery     | ransomware_detection.yml     | 🚨 Critical | ❌ Pending |
| Lateral Movement     | T1021.002    | SMB/Windows Admin Shares    | lateral_movement.yml         | 🔴 High  | ❌ Pending |
| Lateral Movement     | T1550.002    | Pass the Hash               | lateral_movement.yml         | 🔴 High  | ❌ Pending |

---

## Coverage Summary

| Tactic               | Covered | Total ATT&CK |
|----------------------|---------|--------------|
| Credential Access    | ✅ 3    | 17           |
| Defense Evasion      | ✅ 2    | 42           |
| Privilege Escalation | ✅ 1    | 13           |
| Lateral Movement     | ✅ 2    | 9            |
| Command & Control    | ✅ 1    | 16           |
| Impact               | ✅ 2    | 13           |
| **Total**            | **11**  | **110+**     |

---

## 📌 Roadmap: Next Techniques to Cover

| Priority | Technique ID | Name                        |
|----------|--------------|-----------------------------|
| 🔴 High  | T1003        | OS Credential Dumping (LSASS) |
| 🔴 High  | T1059.001    | PowerShell Abuse            |
| 🔴 High  | T1566.001    | Spearphishing Attachment    |
| 🟠 Medium| T1078        | Valid Accounts              |
| 🟠 Medium| T1190        | Exploit Public-Facing App   |
| 🟡 Low   | T1496        | Resource Hijacking (Cryptomining) |
