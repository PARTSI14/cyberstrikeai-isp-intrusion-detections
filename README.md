# CyberStrikeAI ISP intrusion: analysis, hunting and detections

Detection engineering and incident analysis for the **AI-assisted Linux intrusion at an internet service provider** that Microsoft Threat Intelligence published on **1 December 2026**. The attacker went from first command to reading subscriber records in about **7 minutes**, and planted web shells on three more servers within **13 minutes**.

<p align="center">
  <img src="assets/cyberstrikeai-isp-intrusion.png" width="540" alt="7 minutes to customer data: timeline of the AI-assisted ISP intrusion (T+0 PHP app exploited, T+7m subscriber records queried, T+13m web shells on three peers, later privilege probing, persistence and an internal relay)">
</p>

This repository turns that report into:

- an **incident analysis** written in incident-report order (NIST SP 800-61),
- a **hunting checklist** that covers every reported technique, phase by phase,
- **10 KQL queries** for Microsoft Defender XDR and **5 Sigma rules** (converted to KQL and Splunk SPL in CI),
- a **read-only Linux triage script**, IOCs and an **ATT&CK Navigator layer**.

## At a glance

| Item | Detail |
| --- | --- |
| Victim | Unnamed internet service provider |
| Published | 1 Dec 2026, Microsoft Threat Intelligence |
| Entry point | Vulnerable custom PHP application on an internet-facing Linux server |
| Tooling | Infrastructure linked to a self-hosted **CyberStrikeAI** console; later a modified ARTEX build ("Hounded") on the same host |
| AI role | AI-assisted orchestration of parts of the operation; no proof of full autonomy |
| Speed | Subscriber records queried ~7 min after first command; shells on 3 peers within 13 min; contained within a few hours |
| Data | Names, addresses, phone numbers, account IDs, equipment network IDs |
| Related | 7 more intrusions with a similar pattern: government, telecom and payments, national rail, retail, university, business school, shared hosting |

## Attack chain

```
Custom PHP app (T1190)
  └─ host recon + read app config / credential decoder / DB settings (T1082, T1552.001)
       └─ app's own DB helper → subscriber records  (~7 min)  (T1005, T1213)
       └─ peer upload handler → PHP shells on 3 peers (≤13 min) (T1505.003, T1570)
            └─ sudo/pkexec/SUID probing (T1548.003, T1068)
            └─ native payloads from 78[.]47[.]123[.]137 (T1105)
            └─ peer turned into internal relay (T1090.001)
            └─ authorized_keys, cron, beacon script (T1098.004, T1053.003)
```

## Repository contents

| Path | What it is |
| --- | --- |
| [`report/incident-analysis.md`](report/incident-analysis.md) | Full incident analysis in report order: summary, timeline, 8 findings, ATT&CK, IOCs, impact, containment to lessons learned |
| [`hunting/hunting-checklist.md`](hunting/hunting-checklist.md) | Every hunt, by IR phase and ATT&CK tactic, including the 7 related intrusions |
| [`detections/kql/`](detections/kql/) | 10 Defender XDR advanced hunting queries |
| [`detections/sigma/`](detections/sigma/) | 5 Sigma rules for Linux process creation |
| [`scripts/linux_triage.sh`](scripts/linux_triage.sh) | Read-only triage: IOC hash, zz-prefixed PHP, scripts in upload folders, SSH keys, cron, IOC IPs in logs, web-user sudo, listeners |
| [`scripts/convert_sigma.py`](scripts/convert_sigma.py) | Validates Sigma rules; converts to KQL (Defender XDR) and SPL |
| [`iocs/iocs.csv`](iocs/iocs.csv) | IOCs from Microsoft, defanged and raw |
| [`mitre/attack-layer.json`](mitre/attack-layer.json) | ATT&CK Navigator layer: 26 techniques, scored by coverage |
| [`tests/`](tests/) | Tests for the triage script; CI also validates Sigma and the layer |

## Detections

| ID | Name | ATT&CK |
| --- | --- | --- |
| KQL-01 | IOC sweep (network, file, process) | T1105 |
| KQL-02 | Web runtime spawning a burst of distinct shell commands | T1190, T1059.004 |
| KQL-03 | Credential, key and config files read from a web/app context | T1552.001, T1552.004, T1003.008 |
| KQL-04 | sudo / SUID / pkexec probing by a web service account | T1548.003, T1068 |
| KQL-05 | SSH key and crontab changes on app servers | T1098.004, T1053.003 |
| KQL-06 | New PHP/JSP files in web roots and upload folders (zz-prefix flagged) | T1505.003, T1570 |
| KQL-07 | Server turned into an internal relay (new listener + peer clients) | T1090.001 |
| KQL-08 | Linux servers uploading to webhook / notification services | T1567.004 |
| KQL-09 | NTLM relay, coercion and AD CS tooling on Linux | T1557.001, T1187, T1649 |
| KQL-10 | Same tool retried with small parameter changes (adaptive retries) | T1046, T1059 |
| SIG-01 | Web runtime spawns shell running host recon | T1059.004, T1082 |
| SIG-02 | Privilege-escalation probing by web service account | T1548.003, T1068 |
| SIG-03 | Credential or key file read under a web runtime | T1552.001, T1552.004 |
| SIG-04 | curl/wget upload to public webhook service | T1567.004 |
| SIG-05 | Relay, coercion or AD CS tool on Linux | T1557.001, T1187, T1649 |

Thresholds are starting points. Tune them per environment before you turn queries into scheduled rules. The queries are written from scratch for this repository; Microsoft's own hunting queries are in its report.

## Quick start

```bash
# Triage a live host (read-only)
sudo ./scripts/linux_triage.sh --days 30

# Triage a mounted disk image
./scripts/linux_triage.sh --root /mnt/evidence --webroots "var/www opt/app/public"

# Convert Sigma rules
pip install pysigma-backend-kusto pysigma-backend-splunk
python scripts/convert_sigma.py
```

## Why this case matters

Phases that used to take days overlapped within minutes. A SOC that triages alerts in hours sees this intrusion after the data has gone. The defence is behaviour detection on the first burst, secrets out of files, segmented app servers and fast, pre-approved containment.

## Related work in this portfolio

AI-assisted offensive frameworks are a thread across several of my projects. The same infrastructure later ran a modified **ARTEX** build ("Hounded"), the framework behind VAPOR PANDA.

- [hellenic-mfa-vapor-panda-detections](https://github.com/PARTSI14/hellenic-mfa-vapor-panda-detections): VAPOR PANDA / ARTEX campaign and the Greek Ministry of Foreign Affairs (Windows, VPN, mail server)
- [eu-commission-ai-cyberattack-2026](https://github.com/PARTSI14/eu-commission-ai-cyberattack-2026): threat-intelligence assessment of the AI-assisted campaign against the European Commission
- [php2shell-detection-engineering](https://github.com/PARTSI14/php2shell-detection-engineering): PHP web shell detection on Linux
- [greek-gsis-taxisnet-cyberattack-2026](https://github.com/PARTSI14/greek-gsis-taxisnet-cyberattack-2026): December 2026 attack on Greek GSIS infrastructure (Taxisnet, myAADE), Java4Shell and credential stuffing

This repository adds the **Linux application-server** angle: web runtimes, credential files, peer upload handlers and internal relays.

## Sources

- [Microsoft Threat Intelligence: Threat actors use AI-assisted framework to target Linux systems](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) (1 Dec 2026)
- [Microsoft: What defenders need to know about ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) (25 Nov 2026)
- [BleepingComputer: AI pentest tool used to breach ISP's Linux servers](https://www.bleepingcomputer.com/news/security/ai-pentest-tool-used-to-breach-isps-linux-servers-steal-customer-data/) (2 Dec 2026)
- [Daily CyberSecurity: Microsoft links CyberStrikeAI Linux attacks to ISP breach](https://securityonline.info/microsoft-cyberstrikeai-linux-attacks-isp/) (3 Dec 2026)

As of 5 December 2026.

## Disclaimer

For defensive use. Run the triage script only on systems you own or are authorised to investigate.

## License

MIT
