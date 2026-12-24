# SOC Analyst Investigation Report

**Generated:** 2026-12-24T03:14:48Z  
**Author:** Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security  
**Scope:** Synthetic local lab telemetry only — no real customer or production data  
**Incident filter:** All triaged activity

## 1. Executive Summary

- Normalized events ingested: **36** (raw records: 36)
- Alerts generated: **18** (open: 16, escalated: 0, closed/false positive: 2)
- Severity breakdown: CRITICAL 10, HIGH 5, MEDIUM 2, LOW 1
- Triage notes recorded: **11**; incident records: **1**
- Detection rules configured: **12**

## 2. Alert Queue & Analyst Triage

| ID | Severity | Status | Rule | MITRE | Hits | Assigned | Title |
|---|---|---|---|---|---|---|---|
| 17 | CRITICAL | NEW | `RULE-END-005` | T1562.001 | 1 | — | Defense / Logging Configuration Change |
| 16 | CRITICAL | NEW | `RULE-END-005` | T1562.001 | 1 | — | Defense / Logging Configuration Change |
| 15 | CRITICAL | IN_REVIEW | `RULE-AUTH-001` | T1110.001 | 5 | Analyst L1 (Mirage) | Repeated Failed Authentication (Brute Force) |
| 11 | CRITICAL | NEW | `RULE-END-005` | T1562.001 | 1 | — | Defense / Logging Configuration Change |
| 10 | CRITICAL | NEW | `RULE-END-003` | T1543.003 | 1 | — | Service Creation / Persistence |
| 9 | CRITICAL | CLOSED | `RULE-END-002` | T1547.001 | 1 | Analyst L1 (Mirage) | Registry Run Key Persistence (Sysmon 13) |
| 8 | CRITICAL | IN_REVIEW | `RULE-END-001` | T1059.001 | 1 | Analyst L1 (Mirage) | Suspicious Process / Command Line Execution |
| 2 | CRITICAL | NEW | `RULE-AUTH-002` | T1110.003 | 4 | — | Password Spraying Across Accounts |
| 1 | CRITICAL | NEW | `RULE-AUTH-001` | T1110.001 | 5 | — | Repeated Failed Authentication (Brute Force) |
| 5 | CRITICAL | NEW | `RULE-AUTH-004` | T1078 | 2 | — | Impossible Travel (Synthetic Geo) |
| 18 | HIGH | FALSE_POSITIVE | `RULE-NET-001` | T1041 | 1 | Analyst L1 (Mirage) | Suspicious Outbound Network Connection |
| 7 | HIGH | NEW | `RULE-END-001` | T1059.001 | 2 | — | Suspicious Process / Command Line Execution |
| 6 | HIGH | NEW | `RULE-END-004` | T1098 | 1 | — | Special Privileges / Account Manipulation |
| 4 | HIGH | NEW | `RULE-AUTH-003` | T1078 | 1 | — | Odd-Hour Successful Logon |
| 3 | HIGH | NEW | `RULE-AUTH-003` | T1078 | 1 | — | Odd-Hour Successful Logon |
| 14 | MEDIUM | NEW | `RULE-NET-002` | T1071.004 | 1 | — | Suspicious DNS Query (Sysmon 22) |
| 13 | MEDIUM | NEW | `RULE-NET-001` | T1041 | 1 | — | Suspicious Outbound Network Connection |
| 12 | LOW | NEW | `RULE-END-006` | T1053.005 | 1 | — | Scheduled Task Creation (Low-Priority Baseline) |

## 3. Investigation Notes & Evidence

### Alert #17 — Defense / Logging Configuration Change

- **Rule:** `RULE-END-005` | **Severity:** CRITICAL | **Status:** NEW
- **MITRE ATT&CK:** T1562.001 (Defense Evasion)
- **Window:** 2026-12-20T12:26:00Z → 2026-12-20T12:26:00Z | **Hits:** 1 | **Score:** 4
- **Summary:** Audit policy or logging service modification (Security 4719, auditd_config, systemd service stop). | Entities: host=prod-web-01, user=lab_user
- **Evidence UIDs:** d1c8991a4e04
- **Note:** no analyst notes recorded yet

### Alert #16 — Defense / Logging Configuration Change

- **Rule:** `RULE-END-005` | **Severity:** CRITICAL | **Status:** NEW
- **MITRE ATT&CK:** T1562.001 (Defense Evasion)
- **Window:** 2026-12-20T12:25:00Z → 2026-12-20T12:25:00Z | **Hits:** 1 | **Score:** 4
- **Summary:** Audit policy or logging service modification (Security 4719, auditd_config, systemd service stop). | Entities: host=prod-web-01
- **Evidence UIDs:** 0ee5e207a8cc
- **Note:** no analyst notes recorded yet

### Alert #15 — Repeated Failed Authentication (Brute Force)

- **Rule:** `RULE-AUTH-001` | **Severity:** CRITICAL | **Status:** IN_REVIEW
- **MITRE ATT&CK:** T1110.001 (Credential Access)
- **Window:** 2026-12-20T12:22:00Z → 2026-12-20T12:23:12Z | **Hits:** 5 | **Score:** 4
- **Summary:** Four or more failed logons for one account from one source within 15 minutes. | Entities: user=deploy, source_ip=203.0.113.44
- **Evidence UIDs:** 966d19131374, fdbf4d506e1f, 804677e15d6f, aa955bfe3340, 29dd7e06e0be
- **Note** (2026-12-24T03:14:48Z, Analyst L1 (Mirage)): Initial triage started for RULE-AUTH-001
- **Note** (2026-12-24T03:14:48Z, Analyst L1 (Mirage)): Verified 5 failed logons for svc_reports from 198.51.100.23 within 9 minutes; correlated with sshd failures. Escalating credential access attempt. ([evidence](evidence/soc_investigation_report.md))

### Alert #11 — Defense / Logging Configuration Change

- **Rule:** `RULE-END-005` | **Severity:** CRITICAL | **Status:** NEW
- **MITRE ATT&CK:** T1562.001 (Defense Evasion)
- **Window:** 2026-12-20T11:13:00Z → 2026-12-20T11:13:00Z | **Hits:** 1 | **Score:** 5
- **Summary:** Audit policy or logging service modification (Security 4719, auditd_config, systemd service stop). | Entities: host=FIN-APP-01, user=Administrator
- **Evidence UIDs:** 1256034b4753
- **Note:** no analyst notes recorded yet

### Alert #10 — Service Creation / Persistence

- **Rule:** `RULE-END-003` | **Severity:** CRITICAL | **Status:** NEW
- **MITRE ATT&CK:** T1543.003 (Persistence, Privilege Escalation)
- **Window:** 2026-12-20T11:11:30Z → 2026-12-20T11:11:30Z | **Hits:** 1 | **Score:** 5
- **Summary:** New Windows service or system service creation event (Security 4697, Sysmon 19, System 7045). | Entities: host=DC-LAB-01, user=Administrator, service=LabUpdateSvc
- **Evidence UIDs:** 60c81acf14d1
- **Note:** no analyst notes recorded yet

### Alert #9 — Registry Run Key Persistence (Sysmon 13)

- **Rule:** `RULE-END-002` | **Severity:** CRITICAL | **Status:** CLOSED
- **MITRE ATT&CK:** T1547.001 (Persistence, Privilege Escalation)
- **Window:** 2026-12-20T11:10:00Z → 2026-12-20T11:10:00Z | **Hits:** 1 | **Score:** 6
- **Summary:** Registry value written under Run or RunOnce startup keys. | Entities: host=DC-LAB-01, user=Administrator
- **Evidence UIDs:** 071520290d7b
- **Note** (2026-12-24T03:14:48Z, Analyst L1 (Mirage)): Initial triage started for RULE-END-002
- **Note** (2026-12-24T03:14:48Z, Analyst L1 (Mirage)): Sysmon 13 registry Run key write to HKCU\...\Run\UpdateAgent confirmed on DC-LAB-01; persistence indicator. Escalated to L2 for containment review. ([evidence](evidence/soc_investigation_report.md))
- **Note** (2026-12-24T03:14:48Z, Analyst L1 (Mirage)): Sysmon 13 registry Run key write to HKCU\...\Run\UpdateAgent confirmed on DC-LAB-01; persistence indicator. Escalated to L2 for containment review.
- **Note** (2026-12-24T03:14:48Z, SOC Lead (Mirage)): L2 reviewed evidence; synthetic lab incident contained and closed.

### Alert #8 — Suspicious Process / Command Line Execution

- **Rule:** `RULE-END-001` | **Severity:** CRITICAL | **Status:** IN_REVIEW
- **MITRE ATT&CK:** T1059.001 (Execution)
- **Window:** 2026-12-20T10:05:00Z → 2026-12-20T10:05:00Z | **Hits:** 1 | **Score:** 4
- **Summary:** Encoded PowerShell, credential discovery or local account enumeration command lines. | Entities: host=prod-web-01, user=lab_user
- **Evidence UIDs:** f3ba26ca52bf
- **Note** (2026-12-24T03:14:48Z, Analyst L1 (Mirage)): Initial triage started for RULE-END-001
- **Note** (2026-12-24T03:14:48Z, Analyst L1 (Mirage)): Encoded PowerShell command line observed via Sysmon 1 and Security 4688 on dev-ws-07. Reviewed process tree and parent; elevated to L2. ([evidence](evidence/soc_investigation_report.md))

### Alert #2 — Password Spraying Across Accounts

- **Rule:** `RULE-AUTH-002` | **Severity:** CRITICAL | **Status:** NEW
- **MITRE ATT&CK:** T1110.003 (Credential Access)
- **Window:** 2026-12-20T09:11:05Z → 2026-12-20T09:12:12Z | **Hits:** 4 | **Score:** 4
- **Summary:** One source produces failed logons against four or more distinct accounts. | Entities: source_ip=203.0.113.44, host=prod-web-01, distinct_accounts=4
- **Evidence UIDs:** b42702f70e18, e419dad263b8, 008e7dad8391, 64e8ce9f96c4
- **Note:** no analyst notes recorded yet

### Alert #1 — Repeated Failed Authentication (Brute Force)

- **Rule:** `RULE-AUTH-001` | **Severity:** CRITICAL | **Status:** NEW
- **MITRE ATT&CK:** T1110.001 (Credential Access)
- **Window:** 2026-12-20T09:10:02Z → 2026-12-20T09:14:55Z | **Hits:** 5 | **Score:** 4
- **Summary:** Four or more failed logons for one account from one source within 15 minutes. | Entities: user=svc_reports, source_ip=198.51.100.23 | Geos: Accra, GH
- **Evidence UIDs:** 100dbe6a0f76, bf5cfe54e429, ec32bdb1b74f, c02bd6843dc2, ea3f24cdd333
- **Note:** no analyst notes recorded yet

### Alert #5 — Impossible Travel (Synthetic Geo)

- **Rule:** `RULE-AUTH-004` | **Severity:** CRITICAL | **Status:** NEW
- **MITRE ATT&CK:** T1078 (Defense Evasion, Persistence, Privilege Escalation, Initial Access)
- **Window:** 2026-12-20T02:12:00Z → 2026-12-20T03:05:00Z | **Hits:** 2 | **Score:** 5
- **Summary:** Same account authenticates from two different synthetic geolocations inside 2 hours. | Entities: user=svc_domain_admin, geo=London, UK | Geos: Accra, GH, London, UK
- **Evidence UIDs:** 2659e2c8e704, c5e44448532b
- **Note:** no analyst notes recorded yet

### Alert #18 — Suspicious Outbound Network Connection

- **Rule:** `RULE-NET-001` | **Severity:** HIGH | **Status:** FALSE_POSITIVE
- **MITRE ATT&CK:** T1041 (Exfiltration)
- **Window:** 2026-12-20T12:27:00Z → 2026-12-20T12:27:00Z | **Hits:** 1 | **Score:** 3
- **Summary:** Sysmon 3 or application network telemetry to a known suspicious lab IP or exfil port. | Entities: host=prod-web-01, user=svc_sync, dest_ip=203.0.113.44, dest_port=8443
- **Evidence UIDs:** 61450b782410
- **Note** (2026-12-24T03:14:48Z, Analyst L1 (Mirage)): Initial triage started for RULE-NET-001
- **Note** (2026-12-24T03:14:48Z, Analyst L1 (Mirage)): Outbound connection to 10.10.0.10 on 8443 matched lab telemetry allowlist candidate; confirmed sanctioned internal lab service, classified false positive. ([evidence](evidence/soc_investigation_report.md))
- **Note** (2026-12-24T03:14:48Z, Analyst L1 (Mirage)): Outbound connection to 10.10.0.10 on 8443 matched lab telemetry allowlist candidate; confirmed sanctioned internal lab service, classified false positive.

### Alert #7 — Suspicious Process / Command Line Execution

- **Rule:** `RULE-END-001` | **Severity:** HIGH | **Status:** NEW
- **MITRE ATT&CK:** T1059.001 (Execution)
- **Window:** 2026-12-20T10:02:11Z → 2026-12-20T10:03:20Z | **Hits:** 2 | **Score:** 3
- **Summary:** Encoded PowerShell, credential discovery or local account enumeration command lines. | Entities: host=dev-ws-07, user=lab_user
- **Evidence UIDs:** ef04fd9629a1, e5b934934e62
- **Note:** no analyst notes recorded yet

### Alert #6 — Special Privileges / Account Manipulation

- **Rule:** `RULE-END-004` | **Severity:** HIGH | **Status:** NEW
- **MITRE ATT&CK:** T1098 (Persistence, Privilege Escalation)
- **Window:** 2026-12-20T03:07:10Z → 2026-12-20T03:07:10Z | **Hits:** 1 | **Score:** 4
- **Summary:** Special privileges assigned (4672), local account created (4720) or Linux audit identity change. | Entities: host=DC-LAB-01, user=svc_domain_admin
- **Evidence UIDs:** 73d06939676a
- **Note:** no analyst notes recorded yet

### Alert #4 — Odd-Hour Successful Logon

- **Rule:** `RULE-AUTH-003` | **Severity:** HIGH | **Status:** NEW
- **MITRE ATT&CK:** T1078 (Defense Evasion, Persistence, Privilege Escalation, Initial Access)
- **Window:** 2026-12-20T03:05:00Z → 2026-12-20T03:05:00Z | **Hits:** 1 | **Score:** 4
- **Summary:** Successful interactive authentication outside the lab baseline hours. | Entities: user=svc_domain_admin, host=FIN-APP-01 | Geos: London, UK
- **Evidence UIDs:** 2659e2c8e704
- **Note:** no analyst notes recorded yet

### Alert #3 — Odd-Hour Successful Logon

- **Rule:** `RULE-AUTH-003` | **Severity:** HIGH | **Status:** NEW
- **MITRE ATT&CK:** T1078 (Defense Evasion, Persistence, Privilege Escalation, Initial Access)
- **Window:** 2026-12-20T02:12:00Z → 2026-12-20T02:12:00Z | **Hits:** 1 | **Score:** 4
- **Summary:** Successful interactive authentication outside the lab baseline hours. | Entities: user=svc_domain_admin, host=DC-LAB-01 | Geos: Accra, GH
- **Evidence UIDs:** c5e44448532b
- **Note:** no analyst notes recorded yet

### Alert #14 — Suspicious DNS Query (Sysmon 22)

- **Rule:** `RULE-NET-002` | **Severity:** MEDIUM | **Status:** NEW
- **MITRE ATT&CK:** T1071.004 (Command and Control)
- **Window:** 2026-12-20T12:20:45Z → 2026-12-20T12:20:45Z | **Hits:** 1 | **Score:** 2
- **Summary:** DNS query to synthetic beacon / suspicious domain pattern. | Entities: host=dev-ws-07, user=lab_user, query=sync-update.beacon-lab.example
- **Evidence UIDs:** 76895f47a9dc
- **Note:** no analyst notes recorded yet

### Alert #13 — Suspicious Outbound Network Connection

- **Rule:** `RULE-NET-001` | **Severity:** MEDIUM | **Status:** NEW
- **MITRE ATT&CK:** T1041 (Exfiltration)
- **Window:** 2026-12-20T12:20:00Z → 2026-12-20T12:20:00Z | **Hits:** 1 | **Score:** 2
- **Summary:** Sysmon 3 or application network telemetry to a known suspicious lab IP or exfil port. | Entities: host=dev-ws-07, user=lab_user, dest_ip=198.51.100.77, dest_port=4444
- **Evidence UIDs:** 1aa61e418ba2
- **Note:** no analyst notes recorded yet

### Alert #12 — Scheduled Task Creation (Low-Priority Baseline)

- **Rule:** `RULE-END-006` | **Severity:** LOW | **Status:** NEW
- **MITRE ATT&CK:** T1053.005 (Execution, Persistence, Privilege Escalation)
- **Window:** 2026-12-20T11:14:20Z → 2026-12-20T11:14:20Z | **Hits:** 1 | **Score:** 1
- **Summary:** Security 4698 scheduled task creation recorded for baseline review. | Entities: host=dev-ws-07, user=lab_user
- **Evidence UIDs:** 105a706155cb
- **Note:** no analyst notes recorded yet

## 4. Incident Documentation

### INC-001 — INC: Synthetic registry Run-key persistence on DC-LAB-01

- **Severity:** CRITICAL | **Status:** OPEN | **Lead:** Analyst L1 (Mirage)
- **Linked alerts:** #8, #9, #15, #18
- **MITRE techniques:** T1041, T1059.001, T1110.001, T1547.001
- **Summary:** Controlled synthetic telemetry showed Sysmon 13 registry Run key modification and subsequent service/audit changes on DC-LAB-01. Correlated with suspicious PowerShell execution and outbound beacon telemetry in the lab dataset.
- **Impact:** Synthetic lab domain controller flagged for persistence-like activity; no real systems affected.
- **Containment:** Lab endpoint isolated in scenario narrative; alert escalated to L2 and closed after review.

## 5. MITRE ATT&CK Coverage

| Technique | Name | Tactic | Rules | Alerts | Observed |
|---|---|---|---|---|---|
| T1110.001 | Brute Force: Password Guessing | Credential Access | RULE-AUTH-001 | 2 | Yes |
| T1110.003 | Brute Force: Password Spraying | Credential Access | RULE-AUTH-002 | 1 | Yes |
| T1078 | Valid Accounts | Defense Evasion, Persistence, Privilege Escalation, Initial Access | RULE-AUTH-003, RULE-AUTH-004 | 3 | Yes |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Execution | RULE-END-001 | 2 | Yes |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Execution | — | 0 | No |
| T1547.001 | Registry Run Keys / Startup Folder | Persistence, Privilege Escalation | RULE-END-002 | 1 | Yes |
| T1543.003 | Create or Modify System Process: Windows Service | Persistence, Privilege Escalation | RULE-END-003 | 1 | Yes |
| T1098 | Account Manipulation | Persistence, Privilege Escalation | RULE-END-004 | 1 | Yes |
| T1041 | Exfiltration Over C2 Channel | Exfiltration | RULE-NET-001 | 2 | Yes |
| T1071.004 | Application Layer Protocol: DNS | Command and Control | RULE-NET-002 | 1 | Yes |
| T1562.001 | Impair Defenses: Disable or Modify Tools | Defense Evasion | RULE-END-005 | 3 | Yes |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege Escalation | RULE-END-006 | 1 | Yes |

## 6. Audit Trail (most recent 25 actions)

| Timestamp | Actor | Action | Target |
|---|---|---|---|
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | incident_created | incident:1 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | note_added | alert:18 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | status_FALSE_POSITIVE | alert:18 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | note_added | alert:18 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | alert_assigned | alert:18 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | note_added | alert:18 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | status_IN_REVIEW | alert:18 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | note_added | alert:8 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | alert_assigned | alert:8 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | note_added | alert:8 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | status_IN_REVIEW | alert:8 |
| 2026-12-24T03:14:48Z | SOC Lead (Mirage) | note_added | alert:9 |
| 2026-12-24T03:14:48Z | SOC Lead (Mirage) | status_CLOSED | alert:9 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | note_added | alert:9 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | status_ESCALATED | alert:9 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | note_added | alert:9 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | alert_assigned | alert:9 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | note_added | alert:9 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | status_IN_REVIEW | alert:9 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | note_added | alert:15 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | alert_assigned | alert:15 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | note_added | alert:15 |
| 2026-12-24T03:14:48Z | Analyst L1 (Mirage) | status_IN_REVIEW | alert:15 |
| 2026-12-24T03:14:48Z | system | scenario_run | scenario:unusual_network_activity |
| 2026-12-24T03:14:48Z | system | scenario_run | scenario:system_config_change |

---
_Synthetic local lab report. No unauthorized scanning, real credentials or malware involved._
