# Hunting checklist: AI-assisted intrusion into Linux web and app servers

Every check, in incident response order, mapped to the incident report template. Built from Microsoft's 1 December 2026 analysis of the CyberStrikeAI-linked ISP intrusion and seven related intrusions. Queries refer to [`detections/`](../detections/).

**Hunt window:** at least 30 days back. **Speed matters:** in the ISP case, data access started about 7 minutes after the first command.

---

## Phase 1: Detection (report section 3)

- [ ] Which alert fired first? Note host, user, process and time (UTC).
- [ ] Is a web runtime (PHP, Java, Node, httpd) the parent of a shell? If yes, treat it as true positive until shown otherwise.
- [ ] Run **KQL-01** (IOC sweep) across all devices.
- [ ] Start the incident timeline and evidence log now.

---

## Phase 2: Analysis (report sections 4 to 9)

### Scope and data sources (4)
- [ ] Is EDR on every internet-facing Linux server? List gaps.
- [ ] Web access logs, DB audit logs, firewall/flow logs available for the window?
- [ ] Map the app server's reachable peers and its database hosts. They are the likely next targets.

### Initial access
- [ ] Custom web apps (in-house PHP, Java, Node): any recent errors, odd parameters, large POSTs in access logs?
- [ ] Off-the-shelf apps targeted in related cases: **WebLogic**, **Talend**, Node.js apps, CMS platforms (WordPress and others). Patch level and exposure?
- [ ] **SIG-01**: web runtime spawning a shell that runs recon (`uname`, `ulimit`, `whoami`, `id`).
- [ ] **KQL-02**: bursts of 15+ distinct commands from a web runtime in 5 minutes.

### Execution
- [ ] Piped or obfuscated commands from the web user (`base64 -d |`, `| sh`, `eval`).
- [ ] Echo-labelled command batches (an automation marker between commands).
- [ ] Interpreters (`python`, `perl`, `php -r`) started by the web user.

### Discovery
- [ ] Host context: kernel, limits, PHP settings (`disable_functions`, `open_basedir`).
- [ ] File and directory listing of app folders and peer app code.
- [ ] Internal service scans: database listeners (Oracle 1521, MySQL 3306, PostgreSQL 5432, MSSQL 1433), SSH, admin panels.
- [ ] Security software checks (`ps` for EDR agents, `systemctl status` of security services).

### Credential access
- [ ] **KQL-03 / SIG-03**: reads of `.env`, `wp-config.php`, `tnsnames.ora`, `database.yml`, `application.properties`, `.netrc`, `.pgpass`, SSH keys by processes under a web runtime.
- [ ] Reads of credential-decoding code (the app's own decrypt/decode functions).
- [ ] `/etc/shadow` reads (T1003.008).
- [ ] Searches for keys, certificates, SAML config and session files (business school, university cases).
- [ ] Credential and key material in backups (shared hosting case).
- [ ] Cloud role and directory credential requests (rail case).

### Collection and database access
- [ ] DB audit: subscriber or customer tables queried by the app account at unusual times or volumes.
- [ ] DB audit: failed logins followed by quick success with another account or service name.
- [ ] The app's own DB helper run from the command line rather than by the web server.
- [ ] Gift-card, payment or loyalty tables queried (retail case).
- [ ] ERP and booking systems accessed from integration servers (retail, rail cases).

### Privilege escalation
- [ ] **KQL-04 / SIG-02**: `sudo -n -l`, sudoedit, pkexec, SUID searches by web users.
- [ ] Kernel exploit attempts: new binaries in `/tmp` or `/dev/shm` run just before a root shell.
- [ ] New root processes whose parent chain leads back to the web user.

### Lateral movement
- [ ] **KQL-06**: new PHP/JSP files in web roots and upload folders on any server, especially `zz*`-prefixed.
- [ ] Peer upload handlers called with script files (web access logs: POST to upload endpoints, then GET of a `.php`).
- [ ] SSH between app servers that don't normally talk (T1021.004).
- [ ] Tool transfer between peers (T1570): same new binary on several hosts within minutes.
- [ ] Commands run on other hosts through authenticated application APIs (rail case).

### Persistence
- [ ] **KQL-05**: `authorized_keys` changes on app and integration servers.
- [ ] Crontab changes by the web user or root; scripts that call home on a schedule (beacon).
- [ ] Web shells left in several upload locations (university case).
- [ ] Detached agents and background processes owned by the web user (telecom case).
- [ ] Website admin account changes, plugin or option changes in CMS databases (business school case).

### Command and control
- [ ] **KQL-01**: connections to 2[.]26[.]80[.]51, 78[.]47[.]123[.]137, internet-money[.]xyz.
- [ ] **KQL-07**: a server that opens a new listener and starts receiving connections from peers (internal relay).
- [ ] Native executables downloaded by the web user, `chmod +x` on new files.
- [ ] Reverse shells (`bash -i`, `/dev/tcp/`, `nc -e`, `socat`).
- [ ] Default user agents from servers (`curl`, `wget`, `python-requests`). Weak signal, attackers can change them.

### Credential relay against identity (government case)
- [ ] **KQL-09 / SIG-05**: `ntlmrelayx`, `petitpotam`, `printerbug`, `certipy` or similar on Linux.
- [ ] Network logons where a domain controller's machine account authenticates from a non-DC host.
- [ ] AD CS web enrolment (`/certsrv/`) requests from unexpected hosts; new certificates for machine accounts.

### Exfiltration
- [ ] **KQL-08 / SIG-04**: curl/wget uploads to ntfy.sh, webhook.site, Slack, Discord, Telegram, Pipedream.
- [ ] Large HTTP responses from the vulnerable app to one client (data returned through the web response, T1041).
- [ ] Data streamed straight from backups through the app response without staging (hosting case).

### AI-assisted behaviour
- [ ] **KQL-10**: same tool run 4+ times in 10 minutes with changing arguments.
- [ ] Scripts edited and rerun with small changes (offsets, timeouts, account names).
- [ ] Overlapping phases: data access, lateral movement and relay setup within the same hour.
- [ ] Helpers and artefacts deleted soon after use (T1070.004).

### Timeline, MITRE, IOCs, impact (5 to 9)
- [ ] Every confirmed event in the timeline with UTC time, host, user, finding ID.
- [ ] Map findings to ATT&CK; load [`mitre/attack-layer.json`](../mitre/attack-layer.json) and mark what you confirmed.
- [ ] Add new IOCs (hashes of shells you find, IPs, file paths) to the IOC table.
- [ ] Impact: which records, how many subscribers, which credentials. GDPR 72 h, NIS2 24 h / 72 h.

---

## Phase 3: Containment, eradication, recovery (sections 10 to 12)

### Containment (10)
- [ ] Preserve memory and disk of the first server and each peer before changes.
- [ ] Isolate the first server, every peer with a shell, and the relay host.
- [ ] Block the IOCs; cut the relay path; restrict east-west traffic between app servers.
- [ ] Disable the DB accounts the app used and any it tried.
- [ ] Revoke tokens and sessions for accounts whose credentials were readable.

### Eradication (11)
- [ ] Run `scripts/linux_triage.sh` on every reachable host, not just known ones.
- [ ] Remove shells, JSP endpoints, zz-prefixed files, SSH keys, cron entries, beacon scripts, detached agents.
- [ ] Fix the vulnerable app and the peer upload handler; disable PHP shell functions where possible.
- [ ] Rebuild hosts where root was possible or integrity can't be shown.

### Recovery (12)
- [ ] Restore from clean images; deploy code from source control.
- [ ] Rotate DB, service, SSH, API and SAML credentials and keys.
- [ ] Keep KQL-02 to KQL-10 running for at least 30 days.
- [ ] Verify: upload folders, deployed code, scheduled tasks, authorized keys, account changes, listeners, background processes. Deleting one shell is not recovery.

---

## Phase 4: Lessons learned (section 13)
- [ ] How long from first command to first alert, and from alert to isolation?
- [ ] Which hosts had no EDR?
- [ ] Which secrets lived in files, and why?
- [ ] Could the app servers reach each other and the database more than needed?
- [ ] Would decoy credentials have caught the harvest in minute one?
- [ ] Can high-confidence web shell alerts trigger automatic isolation?
