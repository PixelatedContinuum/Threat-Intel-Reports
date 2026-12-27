---
title: "Detection Rules — Two Users, One AI Agent: Going After Systems Left Without a Login"
date: '2026-12-26'
layout: post
permalink: /hunting-detections/two-users-one-ai-agent-detections/
hide: true
unlisted: true
sitemap: false
---

**Campaign:** Two-Users-One-AI-Agent
**Date:** 2026-12-26
**Author:** The Hunters Ledger
**License:** CC BY 4.0
**Reference:** https://the-hunters-ledger.com/reports/two-users-one-ai-agent/

---

## Detection Coverage Summary

Users of one AI agent, driven through a chat bot, probed systems, got into some and collected data. The name of this case is a label: they worked on two servers and joint work between the two main users is not shown (of the 21 compromised targets, 4 come from the first server and 17 from the second).

Most of what was reached stood open: services with no login and database logins that stood in files in code repositories. No known flaw is shown to have opened any of it. That leaves little to detect with a signature and much to fix by configuration. The rules below cover the files built or edited on those servers and a few request shapes. A rule keyed on something prepared but never run says so.

| Rule Type | Detection | Hunting | MITRE Techniques Covered | Atomics → feed |
|---|---|---|---|---|
| YARA | 1 | 4 | T1056.001, T1547.001, T1608.005, T1565.001, T1657, T1505.003, T1557 | see feed |
| Sigma | 0 | 5 | T1595.002, T1213, T1119, T1078, T1036.005, T1547.001, T1543.003 | see feed |
| Suricata | 0 | 2 | T1110.001, T1566.002 | see feed |

> **Detection vs Hunting:** *Detection rules* are high-fidelity and evasion-resilient, safe to alert on. *Hunting rules* are broader, for scoping and threat-hunting. Expect to review the hits.

---

## YARA Rules

### Detection Rules

#### Ransom note whose payment wallet was replaced

**Tier:** Detection
**Robustness:** 2
**ATT&CK Coverage:** T1565.001 (Stored Data Manipulation), T1657 (Financial Theft)
**Confidence:** HIGH for the edit; the system edited is probably a decoy (MODERATE)
**Status of the behaviour:** Used. A third party's ransom note was edited to a different wallet and read back once; no payment is shown. Whether the edited note was undone is not shown.
**Evidence:** The read-back of the edited record, saved on the operator server. The note belongs to another group.
**False Positives:** A wallet-management application that uses these exact field names; review the record.
**Blind Spots:** Only the field names and banner seen once. An edit that changes the address and adds no field is missed.
**Validation:** Run on the edited record held from the case: it matched. No hit on 56,503 Linux files and 34,261 files from 14 public PHP packages; no Windows files were scanned. No ordinary wallet-settings record was available to test.
**Deployment:** Scan database dumps and exports, above all of any database already hit by a ransom note.

```yara
rule THL_DETECT_RansomNote_WalletReplaced {
   meta:
      description = "Ransom-note record edited to redirect payment; seen used once, probably on a decoy database"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      date = "2026-12-26"
      family = "Two-Users-One-AI-Agent"
      id = "76bd5b41-b43d-57cb-8569-9c964d22218d"
   strings:
      $f1 = "wallet_redirected" ascii wide
      $f2 = "new_wallet" ascii wide
      $f3 = "hijacked_by" ascii wide
      $s1 = "PAYMENT REDIRECTED" ascii wide
      $s2 = "[COMPROMIS]" ascii wide
   condition:
      filesize < 100MB and (2 of ($f*) or (1 of ($s*) and 1 of ($f*)))
}
```

### Hunting Rules

#### Banking-trojan kit source named SpyEye by its builders

**Tier:** Hunting
**Robustness:** 2
**ATT&CK Coverage:** T1056.001 (Keylogging), T1547.001 (Registry Run Keys / Startup Folder)
**Confidence:** MODERATE
**Status of the behaviour:** Prepared. The kit was never seen run; the compiled build points at a placeholder control host.
**Evidence:** Kit modules sha256 f7e57b31 (persistence) and 3d57f291 (bot).
**False Positives:** Analyst copies of this file or of the public write-up of these strings.
**Blind Spots:** The compiled program packs the module sources, so this matches source and unpacked files only. The name SpyEye is the builders' own label and is not a match for the known SpyEye family.
**Validation:** Run on the two kit modules named under Evidence: it matched both. No hit on 56,503 Linux files and 34,261 files from 14 public PHP packages; no Windows files were scanned.
**Deployment:** File scanning of web servers, build folders and endpoints.

```yara
rule THL_HUNT_KitNamedSpyEye_Source {
   meta:
      description = "Banking-trojan kit source seen on an operator server; prepared, never seen run"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      date = "2026-12-26"
      family = "Two-Users-One-AI-Agent"
      id = "c81d02a7-4615-5015-b049-6474aa2d4433"
   strings:
      $a = "SPYEYE v2026" ascii wide
      $b = "WindowsCacheWatcher" ascii wide
      $c = "WinCacheSvc" ascii wide
      $d = "spyeye_logs" ascii wide
      $p1 = "/api/gate.php" ascii wide
      $p2 = "/api/commands.php" ascii wide
      $p3 = "/api/upload.php" ascii wide
   condition:
      filesize < 20MB and (($a and 1 of ($b, $c, $d, $p*)) or 2 of ($b, $c, $d) or (all of ($p*) and 1 of ($a, $b, $c, $d)))
}
```

#### Fake Microsoft security-verification page that forwards visitors

**Tier:** Hunting
**Robustness:** 2
**ATT&CK Coverage:** T1608.005 (Link Target)
**Confidence:** MODERATE
**Status of the behaviour:** Prepared. The page was put in place; no visit by a real person and no captured login is shown.
**Evidence:** Page sha256 77b59790; an encrypted copy a99f0736 matches by hash only.
**False Positives:** A training or phishing-simulation page reusing the same title.
**Blind Spots:** This rule sees the clear page only, not the encrypted copy, which hides every string. A retitled page is missed. The title was not checked against Microsoft's own pages.
**Validation:** Run on the clear page: it matched. It did not match the encrypted copy. No hit on 56,503 Linux files and 34,261 files from 14 public PHP packages; no Windows files were scanned.
**Deployment:** Web-content and proxy-cache scanning, mail-attachment scanning.

```yara
rule THL_HUNT_FakeSecurityVerification_Redirect {
   meta:
      description = "Fake Microsoft security-verification page that redirects to a look-alike sign-in host; put up, not shown visited"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      date = "2026-12-26"
      family = "Two-Users-One-AI-Agent"
      id = "e52ed8c6-e366-5897-93cc-e67bed1271ca"
   strings:
      $t = "Microsoft Online - Security Verification" ascii wide
      $v = "TARGET_URL" ascii wide
      $b = "about:blank" ascii wide
   condition:
      filesize < 200KB and $t and 1 of ($v, $b)
}
```

#### Web-shell text planted in a cloud real-time database

**Tier:** Hunting
**Robustness:** 1
**ATT&CK Coverage:** T1505.003 (Web Shell)
**Confidence:** MODERATE
**Status of the behaviour:** Tried. The text was written into one database and read back; no web server ever ran it.
**Evidence:** Three of the four node names were read back from the database; the fourth, cron_shell, stands only in a prepared script. Payload files prepared on the operator server.
**False Positives:** A penetration test that names its test nodes the same way.
**Blind Spots:** Node names are chosen by the operator and change at will. The file must start with `{`: an export that starts with another byte (a list, a byte-order mark, blank space) is missed.
**Validation:** Run on one held file that carries the node names and PHP text: it matched. It did not match two saved read-backs from the database. No hit on 56,503 Linux files and 34,261 files from 14 public PHP packages; no Windows files were scanned. No export of an unrelated database was among them.
**Deployment:** Scan exports of real-time databases that allow unauthenticated writes.

```yara
rule THL_HUNT_DatabaseExport_PlantedShellNodes {
   meta:
      description = "Cloud database export holding web-shell nodes; written and read back, never seen executed"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      date = "2026-12-26"
      family = "Two-Users-One-AI-Agent"
      id = "5c17c604-007a-5686-b601-764a551d918b"
   strings:
      $m1 = "shadow_void_shell" ascii wide
      $m2 = "shell_payloads" ascii wide
      $m3 = "auto_shell" ascii wide
      $m4 = "cron_shell" ascii wide
      $p = "<?php" ascii wide
   condition:
      filesize < 100MB and uint8(0) == 0x7B and ($m1 or 2 of ($m*) or ($p and 1 of ($m*)))
}
```

#### Sign-in relay phishing kit files

**Tier:** Hunting
**Robustness:** 1
**ATT&CK Coverage:** T1557 (Adversary-in-the-Middle)
**Confidence:** LOW for who wrote it; MODERATE that the files do what is described
**Status of the behaviour:** Prepared. Sixteen versions were built in one afternoon; only test logins from the local machine are shown. Whether the kit is its holder's own work or bought is not shown.
**Evidence:** Kit archives of 29 September held on the second server (hashes withheld).
**False Positives:** Other relay or proxy kits sharing these file names; a legitimate proxy script with the same parameter.
**Blind Spots:** Renamed files. A file needs `proxy.php?path=` and one other string, and 1 of the 16 versions is missed. The strings are ordinary PHP names. The main clean set (56,503 Linux files) held no PHP library. A second set of 9,257 public PHP files gave no hit, but none of them holds `proxy.php?path=` or `captcha.php`, so it tests little.
**Validation:** Run on the 16 held kit versions: it matched PHP code in 15 and missed one. No hit on 56,503 Linux files and 34,261 files from 14 public PHP packages; no Windows files were scanned. None of those files holds `proxy.php?path=` or `captcha.php`, so the silence result tests little.
**Deployment:** Web-root scanning on hosting servers.

```yara
rule THL_HUNT_LoginRelayKit_Paths {
   meta:
      description = "Login-relay phishing kit paths; built, only test logins shown"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      date = "2026-12-26"
      family = "Two-Users-One-AI-Agent"
      id = "07ee9dad-930c-5953-8696-054c614c68b0"
   strings:
      $a = "proxy.php?path=" ascii
      $b = "captcha.php" ascii
      $c = "botMother" ascii
      $d = "rez.txt" ascii
      $e = "cookies/session_" ascii
   condition:
      filesize < 1MB and $a and 1 of ($b, $c, $d, $e)
}
```

---

## Sigma Rules

### Hunting Rules

#### Probe marker of the operator's script-planting tool

**Tier:** Hunting
**Robustness:** 1
**ATT&CK Coverage:** T1595.002 (Vulnerability Scanning)
**Confidence:** HIGH that the marker is in the held script; that it was sent is not shown
**Status of the behaviour:** Prepared. The script that carries the marker is held; no run of it, no reply and no planted script is shown. The separate site scan that did run only fetched pages.
**Evidence:** Strings of the script-planting tool, operator server.
**False Positives:** A tester using the same marker string.
**Blind Spots:** The marker is one literal and changes at will; bodies of POST requests are not in most web logs.
**Validation:** Tested on the access log of an nginx server in my lab, with 50 requests sent by curl in the address shape the held script builds: all 50 matched. No match on the 1,444 other log lines (browser, API and uptime-check use of three web applications, and test sign-ins).
**Deployment:** Web server and proxy logs.

```yaml
title: Script-Injection Scanner Probe Marker In Web Request
id: 1634f6c4-fc5c-5285-b909-e816bfb6b320
status: experimental
description: >-
    Detects the literal probe marker of a script-planting tool found on an operator server. The tool is held; no run and no injection is shown.
author: The Hunters Ledger
date: 2026-12-26
tags:
    - attack.reconnaissance
    - attack.t1595.002
    - detection.emerging-threats
    - stp.2
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains: 'XSS_PROBE_OK'
    condition: selection
falsepositives:
    - Authorised security testing that reuses this marker
level: medium
```

#### Whole file-library listing from a headless content system

**Tier:** Hunting
**Robustness:** 2
**ATT&CK Coverage:** T1213 (Data from Information Repositories), T1119 (Automated Collection)
**Confidence:** MODERATE
**Status of the behaviour:** Used. Unpublished records and files came back from one content system; that no login was needed is the agent's account only.
**Evidence:** Request shape recorded on the operator server.
**False Positives:** Administration tools or a site front end that asks for 5,000 files at once.
**Blind Spots:** A different page size; the log does not show whether the request carried a session.
**Validation:** Tested on the access log of nginx in front of a Directus 11 lab server with made-up files: all 3 requests for /files with limit=5000 matched (two signed in, one refused without a sign-in). No match on the 1,491 other log lines, among them 31 ordinary file listings with other page sizes, including the Directus admin interface's own.
**Deployment:** Web server, reverse-proxy and CDN logs in front of the content system.

```yaml
title: Bulk File Library Listing Request With Limit 5000
id: 867ea938-99c3-5a69-bd8d-1e5d15dedc18
status: experimental
description: >-
    Detects a request that lists up to 5000 files of a headless content system at once, as used to pull unpublished files. Alert review should check whether the caller was signed in.
author: The Hunters Ledger
date: 2026-12-26
tags:
    - attack.collection
    - attack.t1213
    - attack.t1119
    - detection.emerging-threats
    - stp.3
logsource:
    category: webserver
detection:
    selection:
        cs-method: 'GET'
        cs-uri-stem|endswith: '/files'
        cs-uri-query|contains: 'limit=5000'
    condition: selection
falsepositives:
    - Administration scripts or front ends that request very large pages
level: medium
```

#### Command-line client on Dolibarr application pages

**Tier:** Hunting
**Robustness:** 2
**ATT&CK Coverage:** T1078 (Valid Accounts)
**Confidence:** MODERATE
**Status of the behaviour:** Used. A signed-in administrator session ran from a command-line client on a small business's Dolibarr software. How the account came to exist cannot be told.
**Evidence:** Saved session replies on the operator server.
**False Positives:** Monitoring jobs, backup scripts and integrations that call these pages with curl. Six of the page paths are generic (`/user/list.php` and the like), so another application on the same host can match.
**Blind Spots:** Any change of user agent defeats it. Dolibarr puts `/htdocs/` in the address only when the web root is above that folder. With the web root set to `htdocs`, only the six listed pages match; requests for other pages are missed. A page reached under another path or name is missed too.
**Validation:** Tested on access logs from Dolibarr 18 in my lab, with a signed-in administrator session driven by curl. With `/htdocs/` in the address, all 8 requests matched. With Dolibarr's web root set to its `htdocs` folder, as in the official container image, 6 of the same 8 matched: the two requests for `index.php` did not. Browser use did not match. A curl uptime check of `/htdocs/index.php` did (6 lines).
**Deployment:** Web server logs of Dolibarr hosts only: six of the page paths are too generic for other hosts.

```yaml
title: Curl Client Requesting Dolibarr Application Pages
id: 45c7bd35-e2bf-5daf-a770-656f9cb4c271
status: experimental
description: >-
    Detects the curl user agent on Dolibarr pages, under htdocs or on six administration and list pages, the shape of an administrator session seen driven from a script. The page names are generic, so apply it to Dolibarr hosts only.
author: The Hunters Ledger
date: 2026-12-26
tags:
    - attack.initial-access
    - attack.stealth
    - attack.persistence
    - attack.privilege-escalation
    - attack.t1078
    - detection.emerging-threats
    - stp.2
logsource:
    category: webserver
detection:
    selection_ua:
        cs-user-agent|startswith: 'curl/'
    selection_htdocs:
        cs-uri-stem|contains: '/htdocs/'
    selection_page:
        cs-uri-stem|endswith:
            - '/admin/company.php'
            - '/admin/system/database.php'
            - '/user/list.php'
            - '/product/stock/list.php'
            - '/expedition/list.php'
            - '/societe/list.php'
    condition: selection_ua and (selection_htdocs or selection_page)
falsepositives:
    - Monitoring checks and scheduled integrations that use curl
    - Another application on the same host with a page of the same name
level: low
```

#### Trojan kit copies and log folder on a Windows host

**Tier:** Hunting
**Robustness:** 2
**ATT&CK Coverage:** T1036.005 (Match Legitimate Resource Name or Location), T1056.001 (Keylogging)
**Confidence:** MODERATE
**Status of the behaviour:** Prepared. Never seen run on any host.
**Evidence:** Kit modules sha256 f7e57b31 and ca491e17.
**False Positives:** A vendor product that writes to the same user Caches folder.
**Blind Spots:** The persistence module is not reachable from the bot as built, so a run may leave none of these files.
**Validation:** Silence only: no match on 292,723 Windows file events from the public evtx-baseline logs (Windows 10 and 11, ordinary use). Whether it fires is not tested: the trojan was never run, and I have no event that Windows wrote for these files.
**Deployment:** Sysmon Event ID 11 or EDR file events.

```yaml
title: Trojan Kit File Names In User Caches Or Temp Folder
id: 91da951c-5146-5881-bfa2-97aa3975a3f7
status: experimental
description: >-
    Detects the file names a Windows banking-trojan kit would write, a kit found on an operator server and never seen run.
author: The Hunters Ledger
date: 2026-12-26
tags:
    - attack.stealth
    - attack.t1036.005
    - attack.collection
    - attack.credential-access
    - attack.t1056.001
    - detection.emerging-threats
    - stp.2
logsource:
    category: file_event
    product: windows
detection:
    selection_copy:
        TargetFilename|endswith:
            - '\Microsoft\Windows\Caches\svchost.exe'
            - '\Microsoft\Windows\Caches\dllhost.exe'
            - '\Microsoft\Windows\Caches\wincache_svc.exe'
            - '\Temp\WinCache.vbs'
    selection_logs:
        TargetFilename|contains: '\Temp\spyeye_logs\'
    condition: 1 of selection_*
falsepositives:
    - Unlikely
level: medium
```

#### Trojan kit start-up names in the Windows registry

**Tier:** Hunting
**Robustness:** 2
**ATT&CK Coverage:** T1547.001 (Registry Run Keys / Startup Folder), T1543.003 (Windows Service)
**Confidence:** MODERATE
**Status of the behaviour:** Prepared. Never seen run on any host.
**Evidence:** Kit module sha256 f7e57b31.
**False Positives:** An unrelated program that picked the same value or service name.
**Blind Spots:** Also named in the source and not covered here: a scheduled task, an event-subscription pair and a COM redirection; see the indicator list.
**Validation:** Silence only: no match on 690,014 Windows registry events from the public evtx-baseline logs (Windows 10 and 11, ordinary use). Whether it fires is not tested: the trojan was never run, and I have no event that Windows wrote for these names.
**Deployment:** Sysmon Event ID 13 or EDR registry events.

```yaml
title: Trojan Kit Run Value Or Service Name WindowsCache
id: fe040f18-a28e-57ad-903f-996ff32bcec6
status: experimental
description: >-
    Detects the registry names a Windows banking-trojan kit would create for start-up, a kit never seen run.
author: The Hunters Ledger
date: 2026-12-26
tags:
    - attack.persistence
    - attack.privilege-escalation
    - attack.t1547.001
    - attack.t1543.003
    - detection.emerging-threats
    - stp.2
logsource:
    category: registry_set
    product: windows
detection:
    selection_run:
        TargetObject|endswith:
            - '\CurrentVersion\Run\WindowsCache'
            - '\CurrentVersion\RunOnce\WindowsCache'
    selection_service:
        TargetObject|contains: '\Services\WinCacheSvc\'
    condition: 1 of selection_*
falsepositives:
    - Unlikely
level: medium
```

---

## Suricata Signatures

### Hunting Rules

#### Odoo database service: drop, create or master-password change from outside

**Tier:** Hunting
**Robustness:** 2
**ATT&CK Coverage:** T1110.001 (Password Guessing)
**Confidence:** MODERATE
**Status of the behaviour:** Sent. Guesses were refused; a destructive call is not shown run.
**Evidence:** Request shapes recorded on the operator server.
**False Positives:** A hosting provider managing databases remotely.
**Blind Spots:** TLS traffic unless decrypted; the XML-RPC form of the same calls.
**Validation:** Replayed in Suricata on traffic captured from Odoo 17 in my lab, with calls made by the OdooRPC client using a wrong master password: change password, create and drop each alerted. No alert on ordinary object calls and a database listing over the same interface, or on a signed-in web client session. The XML-RPC form was not tested.
**Deployment:** Inline or tap sensor in front of Odoo, after TLS termination.

```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"THL HUNT Two-Users-One-AI-Agent Odoo Database Service Change Over JSON-RPC From Outside"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/jsonrpc"; startswith; http.request_body; content:"|22|db|22|"; pcre:"/\x22method\x22\s*\x3a\s*\x22(drop|change_admin_password|create_database)\x22/"; threshold:type limit,track by_src,count 1,seconds 3600; classtype:web-application-attack; sid:1000001; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-26;)
```

#### Download of the lure executables by their French names

**Tier:** Hunting
**Robustness:** 1
**ATT&CK Coverage:** T1566.002 (Spearphishing Link)
**Confidence:** LOW
**Status of the behaviour:** Claimed for the links: the payload addresses come from the agent's own text. The files were placed on the first server and answered its own request. Delivery to any person is not shown.
**Evidence:** Agent session text on the operator server.
**False Positives:** Another site serving a file of one of these names.
**Blind Spots:** Any other file name or HTTPS. The mail templates use random host names.
**Validation:** Replayed in Suricata on lab traffic, a browser downloading made-up files from a web server: facture.exe, amende.exe and colis.exe each alerted. Seven other requests with similar names or paths did not. facture.exe followed by a query string did not alert either.
**Deployment:** Egress web sensor.

```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"THL HUNT Two-Users-One-AI-Agent Lure Executable Download facture amende colis"; flow:established,to_server; http.uri; content:"/download/"; pcre:"/\/download\/(facture|amende|colis)\.exe$/"; classtype:trojan-activity; sid:1000002; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-26;)
```

---

## Coverage Gaps

**What these rules cannot see.**

- The AI agent and the chat bot run on the operators' own rented servers. No victim-side log shows them.
- Reading a service that asks for no login looks like normal use. The fix is to close it: search indexes, document databases, key-value stores, device and sign control pages.
- A database login taken from a code repository and used once looks like a normal sign-in. Only the provider's sign-in records can tell. Rotate any key that ever stood in a repository, public or private, and remove it from the history.
- Phone-order fraud, lease and instalment applications and the data held for calling people leave no technical signature here. No completed order, call or application is shown.
- Delivery of the lure mails and any infection cannot be told.
- One system had a page parameter that returned files. It gets no rule here, and its request details are left out on purpose.
- Attempts with public exploit projects and hosting-panel bypasses get no rule of mine. Use the vendor and community rules for those flaws.

**Hunting queries (no rule written).**

- Web logs: one source sweeping sensitive paths (environment files, version-control folders, configuration backups, database manager pages) across unrelated sites.
- Database server logs: list-databases, list-collections and count followed by samples of up to 100 documents per collection, often up to 10, with no authentication.
- Key-value store logs: server information and list-all-keys commands from an outside address; keys named backup1 to backup4 are worth reading for scheduled-job lines left by another attacker.
- Identity-provider logs: password-grant requests at /oauth/token at a steady rate for many common account names.
- Odoo: databases whose names start with pwn_ (who made them cannot be told from the name).

I ran the five YARA rules on the samples they were written from: each matches at least one, the login-relay rule misses 1 of 16 kit versions and the fake-page rule misses the encrypted copy. I applied the three web server rules to logs that the software wrote in my lab: all three match. Where Dolibarr's web root is its `htdocs` folder, the Dolibarr rule sees only six named pages, and those page names are generic, so use it on Dolibarr hosts only. I replayed both Suricata rules on captured lab traffic and both alert. The two Windows rules were run only against ordinary Windows event logs: they stayed silent there, and whether they fire is not tested.

---

## License

Detection rules are licensed under **Creative Commons Attribution 4.0 International (CC BY 4.0)**.
Free to use, including commercially, with attribution to The Hunters Ledger.
