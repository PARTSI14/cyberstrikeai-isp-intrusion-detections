# Incident analysis: AI-assisted Linux intrusion at an ISP (CyberStrikeAI)

Written in the structure of an incident report (NIST SP 800-61 order), from public information only. Primary source: Microsoft Threat Intelligence, 1 December 2026. This is an analyst's reconstruction for training and detection engineering, not the victim's report.

## 1. Document control

| Field | Value |
| --- | --- |
| Incident | AI-assisted intrusion into Linux application servers at an unnamed ISP |
| Source | Microsoft Threat Intelligence, published 1 Dec 2026 |
| Analyst | Stelios Partsinevelos |
| Report date | 2026-12-05 |
| Intrusion date | Not disclosed |
| Severity | Critical (personal data of subscribers accessed) |
| Status | Contained by the victim within a few hours of first console contact |

## 2. Executive summary

**What happened.** An attacker broke into a Linux server at an internet service provider through a vulnerable, custom-built PHP web application. About seven minutes after the first command Microsoft recovered, the attacker was reading subscriber records from the company's database. Within 13 minutes, it had planted web shells on three more servers.

**How it was done.** The attacker used tooling linked to CyberStrikeAI, an AI-assisted penetration-testing framework. Microsoft assesses that AI coordinated parts of the operation, with fast retries and adjustments after each failure. It found no proof the operation ran fully on its own.

**Impact.** Subscriber names, addresses, phone numbers, account identifiers and network identifiers of customer equipment were queried. Microsoft does not give a subscriber count. Microsoft found seven other intrusions with a similar pattern across government, telecom and payments, rail, retail, education and hosting.

**Top recommendations.**
1. Patch and restrict internet-facing applications, including custom code. Disable PHP functions that run shell commands.
2. Move credentials out of config files into a secrets manager; rotate everything the app server could read.
3. Restrict east-west and outbound traffic from app servers; alert on bursts of commands from web processes.

## 3. Detection: initial alert

| Field | Value |
| --- | --- |
| Alert source | Microsoft Defender for Endpoint (inferred from the alert names Microsoft lists) |
| Example alerts | "Suspicious shell execution from PHP application", "Potential automated attack activity", "Suspicious processes indicative of a web shell" |
| First host | Internet-facing Linux server running a custom PHP application |
| Triage verdict | True positive |

**Why escalated.** A web application process spawning shells that read credentials and query a remote database is a confirmed compromise, not a false positive.

## 4. Analysis: scope and data sources

**Scope.** The initial PHP server, the database host it connects to, three peer application servers that received web shells, and the peer turned into a relay.

| Source | What it shows |
| --- | --- |
| Endpoint telemetry (process, file, network) on Linux | Commands, files written, connections, listeners |
| Web server access logs | Requests to the vulnerable app and to peer upload handlers |
| Database audit logs | Queries on subscriber tables, failed logins with other accounts |
| Network flow / firewall | Outbound attempts, relay traffic between peers |

## 5. Analysis: incident timeline

Times are relative to the first command Microsoft recovered (T+0). Exact dates are not public.

| Time | Host | Event | ATT&CK |
| --- | --- | --- | --- |
| T+0 | PHP server | Exploit of custom PHP app gives command execution as the web user | T1190, T1059.004 |
| T+0 to T+7 min | PHP server | Host context: account, kernel limits, PHP restrictions, app files | T1082, T1083 |
| T+0 to T+7 min | PHP server | Reads app security config, credential-decoding routines, DB connection settings | T1552.001 |
| ~T+7 min | PHP server → DB host | Uses the app's own DB helper with recovered credentials; queries subscriber records | T1005, T1213 |
| In parallel | PHP server | Inspects a peer app, finds its upload handler, tests it | T1083 |
| ≤T+13 min | 3 peer servers | PHP web shells uploaded through the peer upload handler | T1505.003, T1570 |
| Later | PHP server | Oracle listener probe edited and rerun (offset 26 → 28 bytes, timeout 6 → 8 s) | T1046 |
| Later | Peers | `sudo -n -l`, sudoedit, pkexec and SUID checks | T1548.003, T1068 |
| Later | Peers | Native executables deployed, downloaded from 78[.]47[.]123[.]137 | T1105 |
| Later | Peer (relay) | Peers can't reach the internet; another peer set up as internal relay with local listeners | T1090.001 |
| Later | App servers | `authorized_keys` and crontab changes, beacon script | T1098.004, T1053.003 |
| Later | Various | Selected helpers and artefacts deleted | T1070.004 |
| A few hours | All | Containment by the victim | — |

## 6. Analysis: technical findings

### F-01: Initial access through a custom PHP application
The attacker got command execution as the web service user through a vulnerable custom PHP app. Microsoft does not disclose the flaw. Custom code is not covered by vendor patches, so it is often missed in vulnerability management.

### F-02: Credential harvesting from application files
Within minutes, the attacker read the app's security configuration, its routine for decoding stored credentials, and the database connection settings. The app's own design gave away the database password.

### F-03: Database access with the app's own helper
The attacker didn't bring a database client at first. It called the app's built-in database helper with the stolen credentials, so the queries looked like application traffic. When logins failed, it switched to other accounts and service names quickly.

### F-04: Lateral movement through a peer upload handler
By reading the first server's config and testing peer endpoints, the attacker found an upload handler on a peer application. It used it to place PHP shells on three peers within 13 minutes. Microsoft also reports JSP command endpoints and "zz"-prefixed PHP implants across the related intrusions.

### F-05: Privilege-escalation probing
`sudo -n -l`, sudoedit, pkexec and SUID searches. Microsoft does not say whether root was gained on the ISP hosts.

### F-06: Internal relay to beat egress filtering
Two peers could not reach the internet. Within minutes, the attacker configured a third peer with working connectivity as a relay and pointed native payloads at its local listeners.

### F-07: Persistence
Changes to `authorized_keys` on integration and application servers, crontab changes, web shells and a beacon script.

### F-08: AI-assisted operation
Signs Microsoft lists: very fast, overlapping phases; small, deliberate edits to scripts after failures (Oracle probe offsets and timeouts); quick swaps of accounts and routes; tool development during the intrusion. Infrastructure linked to a self-hosted CyberStrikeAI console, later replaced on the same host by a modified ARTEX build called "Hounded".

## 7. Analysis: MITRE ATT&CK mapping

| Tactic | Techniques |
| --- | --- |
| Initial Access | T1190 Exploit Public-Facing Application |
| Execution | T1059.004 Unix Shell |
| Persistence | T1505.003 Web Shell, T1098.004 SSH Authorized Keys, T1053.003 Cron |
| Privilege Escalation | T1548.003 Sudo and Sudo Caching, T1068 Exploitation for Privilege Escalation |
| Defense Evasion | T1070.004 File Deletion, T1518.001 Security Software Discovery |
| Credential Access | T1552.001 Credentials in Files, T1552.004 Private Keys, T1003.008 /etc/passwd and /etc/shadow, T1187 Forced Authentication, T1557.001 LLMNR/NBT-NS Poisoning and SMB Relay, T1649 Steal or Forge Authentication Certificates |
| Discovery | T1082 System Information, T1083 File and Directory, T1046 Network Service Discovery |
| Lateral Movement | T1021.004 SSH, T1570 Lateral Tool Transfer |
| Collection | T1005 Data from Local System, T1213 Data from Information Repositories |
| Command and Control | T1090.001 Internal Proxy, T1105 Ingress Tool Transfer |
| Exfiltration | T1041 Over C2 Channel, T1567.004 Exfiltration Over Webhook |

The credential-access techniques T1187, T1557.001 and T1649 come from the related intrusions, mainly the government case.

## 8. Analysis: indicators of compromise

| Type | Value | Context |
| --- | --- | --- |
| IP | 2[.]26[.]80[.]51 | CyberStrikeAI console contact |
| Domain | internet-money[.]xyz | Associated with the console IP |
| IP | 78[.]47[.]123[.]137 | Executable downloads, connectivity tests, relay destination |
| SHA-256 | 9c70b61a4c0da2dd6d8c998a52c7b60c9d4005e2e36e658e94af9f18fb4f13f1 | PHP web shell |

Machine-readable: [`../iocs/iocs.csv`](../iocs/iocs.csv). IOCs are thin and will age fast; behaviour detections matter more.

## 9. Analysis: impact assessment

| Asset | Impact |
| --- | --- |
| Subscriber database | Records queried: names, addresses, phone numbers, account IDs, equipment network IDs |
| Initial PHP server | Full compromise as web user; credentials exposed |
| Three peer servers | Web shells, native payloads, possible persistence |
| Relay peer | Used to forward attacker traffic |
| Credentials | DB credentials, possibly SSH keys and service credentials on reached hosts |

**Regulatory.** For an EU ISP this would trigger GDPR breach assessment (72 h) and, as an essential entity under NIS2, an early warning within 24 h and notification within 72 h.

## 10. Containment

1. Isolate the PHP server, the three peers and the relay host, preserving memory and disk first.
2. Block 2[.]26[.]80[.]51, 78[.]47[.]123[.]137 and internet-money[.]xyz.
3. Disable or rotate the database accounts the app used and those tried after failures.
4. Remove internet access for the relay path; restrict east-west traffic between peers.

## 11. Eradication

1. Remove web shells, JSP endpoints and zz-prefixed PHP files on every reachable host, not just the three known peers.
2. Remove added SSH keys, crontab entries and the beacon script.
3. Fix the vulnerable PHP app and the peer upload handler; disable `exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen` in PHP where possible.
4. Rebuild hosts where the attacker reached root or where integrity can't be shown.

## 12. Recovery

1. Restore from clean images; deploy app code from source control, not from the server.
2. Rotate all database, service, SSH and API credentials the app servers could read.
3. Monitor for 30+ days with the detections in this repository.
4. Confirm recovery by checking upload folders, deployed code, scheduled tasks, authorized keys, account changes, listeners and background processes.

## 13. Lessons learned and recommendations

**Root cause.** A vulnerable custom PHP app, plus readable credentials on the server and flat east-west access between app servers.

**Detection gaps.** Speed. With phases overlapping in minutes, a SOC that triages alerts in hours sees the intrusion after the data is gone. Detections must fire on the first burst, and containment must be fast or automated.

**Recommendations.**
1. Treat custom web apps as part of the attack surface: code review, WAF, and EDR on every internet-facing Linux server.
2. Secrets out of files and into a secrets manager; least-privilege DB accounts limited to the tables the app needs.
3. Segment app servers from each other; restrict DB listeners to the app hosts that need them.
4. Detect behaviour, not tools: command bursts from web runtimes, credential-file reads, new listeners, retries with small changes.
5. Use deception: decoy credentials in config files are a high-confidence tripwire against this kind of automated harvesting.
6. Pre-approve automated containment (host isolation) for high-confidence web shell alerts.

## Sources

- [Microsoft Threat Intelligence: Threat actors use AI-assisted framework to target Linux systems (1 Dec 2026)](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/)
- [Microsoft: What defenders need to know about ARTEX (25 Nov 2026)](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- [BleepingComputer: AI pentest tool used to breach ISP's Linux servers (2 Dec 2026)](https://www.bleepingcomputer.com/news/security/ai-pentest-tool-used-to-breach-isps-linux-servers-steal-customer-data/)
- [Daily CyberSecurity: Microsoft links CyberStrikeAI Linux attacks to ISP breach (3 Dec 2026)](https://securityonline.info/microsoft-cyberstrikeai-linux-attacks-isp/)
