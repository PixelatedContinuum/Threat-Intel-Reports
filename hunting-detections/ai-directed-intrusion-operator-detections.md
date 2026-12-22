---
title: "Detection Rules — An intrusion campaign against internet-facing servers, with AI agents used in part of it"
date: '2026-12-22'
layout: post
permalink: /hunting-detections/ai-directed-intrusion-operator-detections/
hide: true
unlisted: true
sitemap: false
---

**Campaign:** AI-Assisted-IIS-Intrusion-OneDriveSyncCore
**Date:** 2026-12-22
**Author:** The Hunters Ledger
**License:** CC BY 4.0
**Reference:** https://the-hunters-ledger.com/reports/ai-directed-intrusion-operator/

## Detection Coverage Summary

In this page "the operator" means one operating party. It does not mean that one person is shown.

No rule is printed on this page. We wrote 50 draft rules for this campaign. They rest on names, strings and file hashes from the operator's own files, and those stay withheld for now. The page says what to look for in general terms.

| Rule Type | Rules on this page | Rules withheld |
|---|---|---|
| YARA | 0 | 14 |
| Sigma | 0 | 20 |
| Suricata | 0 | 16 |

The withheld rules pass their format checks. None is shown firing on live data.

You can act now on the indicators other teams have already published: three domain names in two families, the hashes of two files and one scheduled task name. They are in the [indicator feed](/ioc-feeds/ai-directed-intrusion-operator-iocs.json).

## YARA Rules

### Detection Rules

None on this page. The withheld rules cover the PowerShell client, the IIS module source, the web handler, the rebuilt privilege tools and the SQL module.

### Hunting Rules

None on this page.

## Sigma Rules

### Detection Rules

None on this page. You can hunt for the same behaviour with these log sources:

- **Process creation (Sysmon 1, Security 4688).** The IIS worker process (`w3wp.exe`) starts `cmd.exe`, or PowerShell with an encoded command. As written, the IIS module passes each order to `cmd.exe`. PowerShell under that process then starts the C# compiler or changes the IIS module list.
- **Scheduled tasks (Security 4698).** A task named `OneDriveSyncCore`, or any OneDrive-named task that runs PowerShell from ProgramData. As written, it runs every minute as SYSTEM, or every 30 minutes as the web application account. The real OneDrive client does not do this.
- **PowerShell script blocks (4104).** A script that downloads text, checks a keyed hash and passes the result to `Invoke-Expression`.
- **Configuration files.** A new server-wide IIS module, or a new entry in a site's `web.config`, outside a planned change.
- **Disk search and file integrity records.** A new `.ashx` file in a site root, a new DLL in a site's `bin` folder with a matching module entry in `web.config`, or any other script file the team did not deploy. File dates may be set back. The `.ashx` and `bin` forms are as written in the scripts.
- **SQL Server audit.** `xp_cmdshell` is turned on, or a new stored procedure starts PowerShell.

### Hunting Rules

None on this page.

## Suricata Signatures

### Detection Rules

None on this page. In DNS and TLS logs, search for the published domains in the indicator feed and any name under them.

### Hunting Rules

None on this page. On an IIS server where you can read decrypted requests, review repeated requests of any method to diagnostic paths that carry custom headers with long encoded values.

## Coverage Gaps

- **Encrypted traffic.** The client and the web door both use HTTPS. A network sensor sees only names unless it can inspect decrypted traffic.
- **Header logging.** IIS does not log custom headers by default, so its standard logs miss the door's orders.
- **Renamed parts.** A task, folder or module with a new name defeats a search by name. The behaviour searches above still apply.
- **No campaign traffic.** We hold no packet capture from this campaign. Most of the withheld network rules were only checked to load. A few were replayed against constructed requests, and none against campaign traffic.
- **Other intruders.** Some affected servers show signs of a second intruder or of ransomware from another party. Nothing on this page covers those.

## License

Detection guidance is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
