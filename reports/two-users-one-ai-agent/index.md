---
title: "Two Users, One AI Agent: Going After Systems Left Without a Login"
date: '2026-12-26'
layout: post
permalink: /reports/two-users-one-ai-agent/
hide: true
unlisted: true
sitemap: false
preview_severity: high
preview_cover_label: "AI Agent"
category: "Cybercrime"
description: "Two users of one AI agent went after ordinary targets, and most of what opened had been left without a login. What owners should check, close and change, and what the files do and do not show."
detection_page: /hunting-detections/two-users-one-ai-agent-detections/
ioc_feed: /ioc-feeds/two-users-one-ai-agent-iocs.json
detection_sections:
  - label: "YARA Rules"
    anchor: "#yara-rules"
  - label: "Sigma Rules"
    anchor: "#sigma-rules"
  - label: "Suricata Signatures"
    anchor: "#suricata-signatures"
  - label: "Coverage Gaps"
    anchor: "#coverage-gaps"
figure_nav:
  - image: two-users-one-ai-agent-two-strands.svg
    parts:
      - label: "4 and 17 of the 21"
        anchor: "#3-victims-who-was-hit-and-how-far-they-got"
      - label: "First server and Second server"
        anchor: "#8-infrastructure-three-rented-servers"
      - label: "What ties them"
        anchor: "#two-users-and-not-shown-to-be-one-crew"
ioc_highlights:
  - "169[.]58[.]22[.]7"
  - "169[.]58[.]231[.]209"
  - "93[.]95[.]227[.]108"
  - "c02f5ca07ace3d8846d4ac26ff08928798b619d6101bf623634b3cd63e37fbb6"
---

**Campaign Identifier:** AI-Agent-Open-Service-Intrusions-169[.]58[.]22[.]7<br>
**Last Updated:** December 27, 2026<br>
**Threat Level:** HIGH, provisional

> **Risk vs. Campaign Threat Level.** HIGH is provisional and sits above the 4.2/10 score in Section 4. Several of the six ratings measure how far these users got once inside, which was not far. HIGH rests on personal data. The second server's open folder held health and bank data of one organisation, not shown to have been taken by these users, and records came back from systems left open or opened with a login from a code repository.

---

## 1. Executive Summary
{: .hl-tier-1}
{: .hl-tab-overview}

My view, from this case and others I have seen, is that AI tools do not turn a low-skill actor into an advanced one, but they do let that actor go after low-hanging fruit quickly and at scale. Here two French-speaking users of one AI agent got into systems that had mostly been left open. A login would have closed the way in for 16 of the 21 systems and data sets I grade as compromised (4 on the first server, 17 on a second one that the second user ran; joint work by the two users is not shown). That number has limits. Up to 9 of the 15 that stood open may be decoys, only the agent's word says that one of the 15 needed no login, and low skill is well supported for one of the two users only.

- The agent let the first user, who had little attack skill, try many targets with short, plain requests. I hold that at MODERATE, and it is not shown for the second user. That AI made the work faster than it would have been is my inference (LOW to MODERATE), because I have no case without an agent to compare it with.
- Personal data is shown coming back from five of the 21, and how many real people are in it is not known. No money received, completed order, infection or command run on a victim's host is shown.
- The agent reported success it did not have, on both servers (HIGH). A claim in its logs is not a break-in until a reply or a file supports it.
- I cannot tie this to any named actor (INSUFFICIENT).
- For defenders the first fixes are plain ones. Require a login before data is returned, and keep logins out of code repositories.

Section 2 says what to do today, Section 3 shows who was hit and how, and the Confidence Summary shows what would change my mind. HIGH, MODERATE and LOW say how strong my evidence is, and INSUFFICIENT means there is too little to judge.

---

## 2. What Owners Should Check, Close and Change
{: .hl-tier-1}
{: .hl-tab-overview}

If you run a database, a search index, a cache or an admin page that answers from the Internet, find out today whether it asks for a login. Try to read it from an outside connection without signing in. That one question covers most of what opened in this case.

### Close

1. Require a login on everything that returns or accepts data. That includes search indexes, document databases and key-value stores (Elasticsearch, MongoDB and Redis are examples, left open by their settings, not by a flaw), cloud databases, and control pages for devices and signs. No other step here reaches as far.
2. Take databases, caches and admin pages off the public Internet. This covers 14 of the 21, all of them ones a login would also have closed. It also covers one company's business software, if the agent's account of a weak password there is true.
3. Keep logins out of code repositories, public or private. Three of the 21 opened with database logins that stood in environment files (settings files that can hold passwords) in code repositories.
4. Review any page that returns a file by name. One system handed over its own source code that way.

The hard part is that some of these services are open because an app or website was built to read them that way. There the login has to sit in the service's own access rules, since hiding the address does not help. Closing one way in does not close the others.

### Check

The activity shown to be theirs runs from September 20 to December 8, 2026. Within those dates, look for the following.

- Database logs that list all databases or keys from an outside address with no sign-in, followed by samples of up to 100 records from each collection, often up to 10.
- An administrator account that no staff member made, or an administrator session driven by a command-line client.
- One request that lists a whole file library.
- Ransom-note records with added wallet fields, or entries with shell-like names in a cloud database.
- Bank details on recent invoices that differ from the ones your customers know.

If you find any of this, keep the logs and close whatever is open. Then tell your national CERT and, where personal data is involved, your data protection authority.

### Change

- Change every login that has ever stood in a code repository. Deleting the line is not enough, because the old version stays in the repository's history.
- Change any password stored in a settings file that an open page could have returned.
- Change administrator passwords on any service that was open, even if nothing looks altered.

Strong passwords are still worth having, but they are not the lesson here. They would have stopped no entry I can show, and only one that the agent claims.

---

## 3. Victims: Who Was Hit, and How Far They Got
{: .hl-tier-2}
{: .hl-tab-victims}

Access is shown or graded at 21 systems and data sets, and most of them had no login to get past. I name no victim. The rows below describe each system by kind only.

The two servers are separate strands. Four of the 21 come from the first server, which carried the agent both users shared. The other 17 come from the second server, which user 2 ran (HIGH). That users 1 and 2 worked on them jointly is not shown.

### The grades

I count one row for each system, data set or group, so read each figure as a floor and not as a number of organisations. By that count 21 systems or data sets were broken into or read (COMPROMISED), which the table below folds into 18 lines. At least 149 more were contacted, with no success shown (REACHED), and at least 120 were named in the files (LISTED).

COMPROMISED means that data came back or an administrator session was held, with no command shown running on the host. The 21 stand on 19 systems, because three of them share one server.

| Organisation | Grade | What the files show | Latest dated evidence |
|---|---|---|---|
| Business software of one company (owner inferred) | COMPROMISED | A backup archive with stored files on the first server (MODERATE). That it is this company's is inferred | November 3, 2026 |
| Business software of a small business | COMPROMISED | Six saved replies from one administrator session (HIGH). How the account came to exist cannot be told | November 14, 2026 |
| Content system of a public website | COMPROMISED | Unpublished records and files (MODERATE). That no login was needed is claimed | November 13, 2026 |
| Database service, owner not confirmed | COMPROMISED | Reads with no login (HIGH). Filler records and another crew's ransom note. Possible decoy | November 18, 2026 |
| Device-tracking platform | COMPROMISED | Page source and settings read through a page parameter that returned files | September 30, 2026 |
| A customer's data on that platform | COMPROMISED | Device list and message logs, 12 device ids (MODERATE) | September 30, 2026 |
| Sign control page on the same server | COMPROMISED | Three test entries stored in the command queue (HIGH). No change on a sign is shown | September 30, 2026 |
| Product catalogue index | COMPROMISED | Catalogue records, possibly public anyway. Possible decoy | September 30, 2026 |
| Index of an order platform | COMPROMISED | User records and orders | September 30, 2026 |
| Cloud database behind a website | COMPROMISED | Whole database read, text written into it (HIGH) | After September 26, 2026 |
| Cloud database with several products | COMPROMISED | Listings, counts and samples returned with a login from a repository file (HIGH) | September 30, 2026 |
| Call-record database | COMPROMISED | Call and voicemail entries sampled with a login from a repository file (HIGH) | September 30, 2026 |
| Small appointment database | COMPROMISED | Users and three appointments sampled with a login from a repository file (HIGH). Possibly a student or demo project | September 30, 2026 |
| Database already hit by another crew | COMPROMISED | One ransom note edited (HIGH). Probable decoy (MODERATE) | September 30, 2026 |
| Open cache server | COMPROMISED | 57 keys read, a page cache only | September 29, 2026 |
| Three more open cache servers | COMPROMISED | Four keys read on each. Possible decoys | September 29, 2026 |
| Two open key-value stores | COMPROMISED | A scan script's reply line (MODERATE). Possible decoys | September 30, 2026 |
| Index of travel listings | COMPROMISED | The service answered without a login (MODERATE, the weakest of the 21). Possible decoy | October 2, 2026, by the agent's reports |

Whether any of these systems is still open is not known, and neither is whether any of those three logins still works.

### How each was entered

| Way in | Of the 21 | How sure |
|---|---|---|
| Open service, no login | 15 | Shown for 14, claimed for the content system |
| Login from an environment file in a code repository | 3 | Shown; a public repository is inferred |
| Weak password | 1 | Claimed by the agent |
| A page parameter that returned files | 1 | Shown |
| Cannot be told | 1 | The administrator session on the small business's software |

No known flaw is shown to have opened any of them. Several were tried and none is shown to have worked. I hold the table at HIGH for the 18 with a way in that is shown, and one caution goes with it. An agent told to look for open services will fill a list with open services, so this table describes these targets and not how attackers get in at large.

The figure of 16 is the 15 open services plus the system with the file-returning page. Keeping logins out of code repositories covers 3 more. As a count that is HIGH. As general advice from a single case it is MODERATE.

### Decoys in the count

Up to 9 of the 15 open systems may be decoys, which are fake systems set up to be attacked (MODERATE). One is a probable decoy and eight are possible ones, because they held trivial, filler or public content. No owner has confirmed either way.

### What was taken

Data or logins were taken from 14 of the 21 (MODERATE), and those 14 are not alike. Personal data is shown at five, which are the order index, the cloud database behind a website and the three databases opened with logins from repository files. How many real people that is cannot be told, because some of the five may hold test, sample or pilot data.

The other nine are a page cache, a product catalogue, travel listings with no personal field, and a sign-control password seen in a history. The rest of the nine are one website's unpublished records and documents (no customer data found), 18 records with e-mail addresses that read as one small business's customers (MODERATE), a tracking platform's configuration and logs, its customer's device list and message logs, and the company whose backup is inferred. The platform's logs carry phone numbers and e-mail addresses of customer organisations. Whether the backup, the 18 records or those logs hold a person's details is not known.

The appointment data is three records with medical fields, in what may be a student or demo project. A list of cracked passwords for 105 addresses from one of the databases is also held. Who cracked it is not shown.

### Data they held and are not shown to have taken

The largest risk to people may come from data that these users are not shown to have stolen. The second server held health and bank data from one organisation, some of it laid out as call sheets, and a set of logins from another service. That these users took either set is not shown (HIGH). Both look like copies of data that someone else took earlier (MODERATE).

A further set of personal data was also held, and how it was obtained cannot be told (MODERATE). None of the three is counted among the 21. No call, sale or handover of any of it is shown.

---

## 4. Technical Classification: An AI Agent Doing the Hands-On Work
{: .hl-tier-2}
{: .hl-tab-chain}

The tool at the centre of this case is a stock public AI agent, driven from a chat bot on rented servers, that scans, reads databases, writes scripts and prepares fraud material on request. There is no single malware family here. The one Windows malware kit among the files is unfinished and is not shown to have run anywhere.

| Attribute | Value | Confidence |
|---|---|---|
| Type | Intrusion and fraud preparation carried out through an AI agent | HIGH |
| Malware family | Unknown. The builders call their kit SpyEye, and that reads as a name only (MODERATE) | INSUFFICIENT for any known family |
| Skill of user 1 | Low | MODERATE |
| Skill of user 2 | Some server skill. That the attack skill is low is weakly supported, because the orders given on the second server are not held | LOW |
| Skill of the agent | Middling and uneven, on both servers | HIGH |
| Activity shown to be theirs | September 20 to December 8, 2026 | HIGH |

Criminals running an AI agent from a chat bot is a known pattern in 2026, and others reported it before this case ([References](#15-references)).

### How it went, step by step

No one is shown to have done this whole chain, which joins two servers and two users.

| Stage | What they did | Server | Where it is shown |
|---|---|---|---|
| 1. Set up the agent | Rented servers, installed a public AI agent and gave it orders from a chat bot | Both | Agent session files and the chat log |
| 2. Look for targets | Had the agent scan addresses, sweep websites and search public repositories for secrets | Scans on both, the rest on the first | Scan output and saved replies |
| 3. Walk in | Read services with no login, used logins found in repository files, and used one page that returned files | Open services on both, the rest on the second | Raw replies from the systems |
| 4. Take or change data | Copied records, edited one ransom note, wrote text and test entries | Copies on both, changes on the second | Held copies and read-backs |
| 5. Prepare fraud tools | Built or gathered a trojan kit, a login-relay kit, a payment box and call scripts | Trojan and call scripts on the first, the rest on the second | Source files. None is shown used on a victim |
| 6. Try for money | Sent a lure mail run and put another wallet into a ransom demand | Mails from the first, wallet on the second | Mail script log and the edited note. No money is shown received |

The first server here includes the older one, which carried the shared agent before it.

### Risk score

My overall risk score is 4.2/10, a weighted mean of six ratings of what these users and their agent are shown to have done to a target. The ratings are my own judgment, and nothing that is only claimed counts toward them. The score is highest on taking data and lowest on staying in and moving on.

| Dimension | Weight | Score (X/10) | Why |
|---|---|---|---|
| Data exfiltration | 20% | 7 | Data or logins were taken from 14 of the 21 (MODERATE), with personal data shown coming back from five. This fits targeted theft, since many reads are samples and several sets are trivial. For a business, an open service can hand its records to anyone who asks. |
| System compromise | 20% | 4 | No command is shown running on a victim's host. There is one administrator session, one page that returned files, and reads and writes on open data services, which fits partial access. A business should expect its data to be read or altered more than its servers to be taken over. |
| Persistence | 15% | 2 | The trojan kit's persistence is never reached. A second administrator account stood on one business system, and it does not count as a foothold here. That these users made it is MODERATE, and lasting access is not shown. A business that closes the way in should still review its administrator accounts. |
| Evasion | 15% | 3 | Some requests went through Tor, while the virtual machine checks and the scanner-dodging page are not shown meeting anyone. This is minimal evasion. For a business, little effort to hide is shown, so its own logs are worth reading. |
| Lateral movement | 15% | 2 | No move from one victim's system to another is shown. A page on one platform did return connection settings. A business's exposure mostly stops at what the open service holds, unless logins are stored there. |
| Detection challenge | 15% | 6 | A read from a service with no login looks like ordinary use, and a login copied from a repository looks like a normal sign-in, though neither is hidden or encrypted by any special method. A business without a record of who normally connects would probably miss it. |

### What the agent changed

For user 1 the agent replaced skill with plain requests. The messages ask for outcomes, and the agent picked the steps. That is why I hold at MODERATE that it let someone with little skill try a wide range of targets. For user 2 I cannot say the same, because the orders on the second server are not held.

What it did not bring is depth (MODERATE). No command is shown to have run on a victim's host, and no known flaw is shown to have worked. The two deeper results are the administrator session and a flaw the agent found on the spot in one platform's page. Many replies are not held, so "not shown" often means "cannot be told".

The width can be counted. Beyond the 21, another 149 rows show a system that was contacted, with no success shown. Whether that is faster or wider than the same people would have managed alone is an inference (LOW to MODERATE), since plain scripts also scan at this width.

Then there is the noise. In my opinion, from this case and others I have seen, the internet background noise is basically AI bots now. This case cannot measure that. In my reading, much of what this agent did would look like routine scanning in a target's logs.

Low sophistication can still do damage where organisations have weak security fundamentals and hygiene. That is the point I take from this case.

### What the agent claimed, and what the files show

Others have already reported attackers' AI agents overstating or inventing results, among them Anthropic, SOCRadar, Microsoft and Hunt.io. For this case I set the success claims that could be tested against what the captured files show, and list where the two disagree. This is not a count of all its claims.

| What the agent reported | What the files show |
|---|---|
| A successful login at one company's business software | The same session shows the login refused |
| Seven passwords found at another target | The page it tested does not check a password |
| 12 ransom notes taken over | One document, answering behind 4 addresses |
| More than 200 devices at one customer | 12 device ids in the data it pulled |
| 44 valid accounts at a search service | Every row shows no key and zero credits |
| 181 vulnerable websites | A rating of page tags and policy. No flaw was tested |

An owner reading about an "AI attack" should take the same care. A log that says a system fell proves only that the agent said so.

---

## 5. Technical Capabilities Deep-Dive
{: .hl-tier-3}
{: .hl-tab-chain}

What worked was mostly reading what was already open. The harder steps were tried less often, and few are shown to have worked.

### Reading open services and repository logins

The second server's scripts asked databases, search indexes and caches for their contents and saved what came back. Nothing had to be broken, which is also why these reads are hard to spot.

<details markdown="1" class="hl-teardown"><summary>The open-database run, the repository logins and the password guessing</summary>

One run on September 30 tried 27 addresses for open databases, and 6 answered (HIGH). The scripts listed databases and collections, counted the records, then read samples.

The three logins used came from environment files in code repositories. That those repositories were public is my inference, MODERATE for two of the three and LOW for the third, because a second list among the users' files says its cloud keys came from leaked files on GitHub and names the same files for two of these logins, not the third. The second server held 74 sets of keys from 43 code owners. Of these only database logins are shown used, and 3 of the 7 tried opened.

Password guessing opened no account that I can show (MODERATE). On the second server, 249 tries against search servers gave 5 reported successes, all of them one server that lets anyone in. A script marked 45 of 164 accounts on one platform as working, and no reply was saved, so that stays a claim.

</details>

### The page that returned files

One platform had a page parameter that returned files from the server. The agent found it on the spot, and page source and connection settings came back through it (MODERATE). I leave out the request details.

<details markdown="1" class="hl-teardown"><summary>How far that access went</summary>

Backup logs from the same platform are held too, and how they were fetched is not shown. Scripts also asked for system password files and an SSH key. No run of those requests is shown, so I do not count them as taken.

The same server carried two of the other compromised rows, a customer's device data and a sign control page. The control page accepted entries without a check, and three test entries were stored in its queue (HIGH). No change on a sign is shown.

</details>

### The altered ransom note

Another crew had already hit one open database and left a ransom note in it. The second server's scripts changed that note so that it named a different wallet, and read the change back (HIGH). It is the one act in the case with a direct payoff in view, and it was probably aimed at a decoy (MODERATE).

Think of a thief who finds a rival's ransom letter on the table and writes his own account number on it. The victim would still lose the money, and the crew that did the damage would not get it either.

<details markdown="1" class="hl-teardown"><summary>The wallet in the note, and what is known about it</summary>

The private key of that wallet stood in four files on the second server, so whoever wrote them could spend from it (HIGH). Which person that was is not shown. Who or what made the wallet cannot be told (INSUFFICIENT), and whether the swap was a person's idea or the agent's is not known.

Nobody had paid that wallet by 00:34 UTC on December 27, 2026 (HIGH, from one public-chain explorer). A later agent report quotes notes with the first crew's wallet and other data ids. Whether the edited note was undone is not shown.

The edited record carries the fields `wallet_redirected`, `new_wallet` and `hijacked_by`, and the text `PAYMENT REDIRECTED`. Those are what to search for in a database export.

Rival crews replacing or deleting each other's whole notes was reported in January 2017 by Krebs on Security and CSO Online. My searches did not find a report of only the wallet being changed inside another crew's note, and that is no proof that nobody has seen it.

</details>

### Text planted in a cloud database

One cloud database accepted writes without a login. Shell-like text was stored in it and read back (HIGH). Text in a database does nothing until a web server runs it, and no run is shown.

<details markdown="1" class="hl-teardown"><summary>Names to look for in an export</summary>

The entries read back are named `shadow_void_shell`, `shell_payloads` and `auto_shell`. A fourth name, `cron_shell`, stands only in a script. An owner who finds these should close write access first, because the text itself shows that anyone could write there.

</details>

### The administrator session

Six saved replies come from one signed-in administrator session on a small business's Dolibarr software, driven by a command-line client (HIGH). It is one of the two deepest results on the first server.

<details markdown="1" class="hl-teardown"><summary>What is known about the account</summary>

The account was a second administrator account, and how it came to exist cannot be told. That these users made it is MODERATE. An earlier intruder or a supplier is not ruled out. No flaw in Dolibarr is shown. The user list was read inside the session, and nothing is shown changed.

</details>

### One company's business software

A backup archive with stored files stood on the first server, and I read it as taken from one company's business software (MODERATE). The link to that company is inferred, since the archive's own name is generic.

<details markdown="1" class="hl-teardown"><summary>What is only claimed there</summary>

The agent says that it signed in with a weak password, changed the bank details on invoices and removed traces. No held reply shows any of that. I hold the bank-detail change at LOW. Access was refused from November 3 on.

It still matters to anyone who pays invoices. The aim was to move a customer's payment to another account, and a call to a known number before paying a changed account stops that whether or not this one happened.

</details>

### The lure mail run

On November 18 a script handed 974 of 1,000 lure mails to the first server's own mail server in about 12 minutes (HIGH). That is a handover and not a delivery. Whether any mail arrived, or infected anyone, cannot be told.

<details markdown="1" class="hl-teardown"><summary>The lures and the two "infected" machines</summary>

The mails posed as an internet provider, a traffic-fine service and a parcel carrier. The links pointed at executables on the first server, `facture.exe`, `amende.exe` and `colis.exe`, and the addresses come from the agent's own text. Two machines appear on the control list, and both carry the first server's own address.

</details>

---

## 6. Static Analysis: Component Inventory
{: .hl-tier-3}
{: .hl-tab-chain}

Most of the tooling was prepared and is not shown in use. I do not claim the captured set is fully read, since 519 distinct held files were not put through static triage. None of the captured programs was run, and what follows is read from code, logs and saved replies.

| Component | Server | Role | State |
|---|---|---|---|
| AI agent and chat bot | Both | Did the hands-on work | In use |
| Database and wallet scripts | Second | Read open databases, edited one ransom note | Used |
| Banking-trojan kit | First | Windows bot, loader and control server | Unfinished, no run shown |
| Login-relay kit | Second | 16 versions of a proxy that copies a login page | Only local test logins shown |
| Fake verification page | Second | Leads a visitor to a look-alike sign-in host | Put up, no visitor shown |
| Site scan and script-planting tools | First | Rate websites, plant a script | The scan ran, no planting shown |
| Payment-box scripts | Second | Aimed at three sites | No run shown |
| Card, mail-account and reporting tools | Second | Test cards and accounts, mass-report profiles | No run shown |
| Two public PHP exploit projects | First | 62 files, published by others | Sent at one target, no code run |

### The trojan kit

The kit cannot do its job as built. Its control address is a placeholder, so the held program has nowhere to report to (HIGH). A later build with a real address may exist, and the code that handles orders is complete, so the indicators are still worth having.

<details markdown="1" class="hl-teardown"><summary>What is in the kit, and where it fails</summary>

`spyeye_bot.exe` is a 32-bit PyInstaller program built on Python 3.11, with its window hidden and no administrator request. It matches the held source, 88 of 88 string constants. No marker of the old SpyEye family's formats is in the source, and I made no comparison with real SpyEye code.

- The start-up module is never reached, because it lacks the `run` function that the bot looks for (HIGH).
- A separate build setting names the first server as control host, and the bot never reads it (HIGH).
- The form grabber never sets the system proxy and handles plain HTTP only (HIGH).
- No upload of key logs or form data is wired (HIGH). The keylogger does not start by itself, and its import would likely fail in the compiled build (MODERATE).
- Fake-field entries exist for 14 banks, and no code applies them (HIGH).
- Three control designs do not match each other. The bot speaks HTTPS, the kit's own server listens on TCP 4782, and the loader expects HTTP on 8082 (HIGH).

At start the bot runs `net session`, lists security products by install folder, and has PowerShell stop a service named `windowdefender`, which is not a real service name. Only on an order would it turn off the host firewall and set the `DisableAntiSpyware` policy value. Traffic is meant to use AES-256-GCM, and falls back to a repeating-key XOR when the library is missing.

If a working build ever appears, these are the names to look for. The Run and RunOnce value is `WindowsCache`, the task is `MicrosoftEdgeUpdateTask`, the service is `WinCacheSvc`, and the event-subscription pair is `WindowsCacheWatcher_Filter` and `WindowsCacheWatcher_Consumer`. Copies would sit in `%LOCALAPPDATA%\Microsoft\Windows\Caches\` as `svchost.exe`, `dllhost.exe` or `wincache_svc.exe`.

</details>

### The login-relay kit and the fake verification page

These two show the most care, and both stood on the second server. The relay kit sits between a visitor and a real login page and keeps the session cookies. No victim's login is held from either.

<details markdown="1" class="hl-teardown"><summary>How the relay works, and what it caught</summary>

A visitor meets a gate page, the kit fetches the real login page, passes the visitor's login on, keeps the cookie and reports to a chat bot. Sixteen archived versions carry times from 13:29 to 17:23 on September 29. The three rows it marked as valid logins all came from the local machine and look like tests (HIGH). Whether user 2 wrote it, reworked it or bought it cannot be told.

Login-relay kits are widely reported. Files to look for in a web root are `captcha.php`, `rez.txt`, `cookies/session_` files and requests to `proxy.php?path=`.

</details>

<details markdown="1" class="hl-teardown"><summary>The fake verification page</summary>

The page is titled "Microsoft Online - Security Verification". It shows a checkbox and a picture challenge, then sends the visitor to a look-alike sign-in host. It collects nothing itself (HIGH), and it sends scanners to a blank page. An AES-encrypted copy decrypts to the same page.

A tunnel to a local port ran for 26 minutes or more on October 1. That it carried this page is inferred (MODERATE). Who runs the look-alike host is not known. The feed lists it at LOW.

</details>

### The site scan and the script-planting tool

A scan on November 19 covered about 980 distinct domains and only fetched pages. The planting tool is separate, and no run of it is shown.

<details markdown="1" class="hl-teardown"><summary>Scan figures and the marker</summary>

The scan has 1,048 entries, 134 of them errors (HIGH). The planting tool records "injected" without checking the page, so its own records would prove nothing. Its marker is `XSS_PROBE_OK`, and a listener named `xss_listener.py` appends requested paths to a log. No victim capture is shown.

</details>

### The payment box and the other fraud tools

The payment box in the scripts named two wallets. The Bitcoin address is not valid, so it could not be paid. The Ethereum one held no ether and had never sent any by December 27, 2026; payments in other tokens or on other networks were not checked. So this does not say the two users earned nothing.

<details markdown="1" class="hl-teardown"><summary>Fraud steps that were prepared, and how far each got</summary>

| Step | Server | How far it is shown to have got |
|---|---|---|
| Phone orders posing as a shop's existing customer | First | Scripts and buyer lists exist. No call or order shown |
| A phone server with call records switched off | Older | Set up on September 22. No outgoing call shown |
| Suppliers that take a card number by telephone | First | Researched. No contact shown |
| Lease and instalment applications | First | Plans only. No application shown |
| Edited documents, with traces to be removed (October 4 to 9) | First | Requested. What was made was not checked |
| A paid lookup bot and "leak audit" offers | First | The bot ran. No payment shown |
| Card tests from a list that is not held | Second | Scripts only. No result held |
| A mail-account checker written by someone else | Second | No result held |
| A payment box and administrator insert for three sites | Second | 23 scripts. No run shown |
| Call sheets laid out from the health and bank data | Second | They exist. Who laid them out is not shown, and no call is shown |
| A mass-reporting pack against social accounts | Second | Packaged, with no target in it |

</details>

---

## 7. MITRE ATT&CK Mapping
{: .hl-tier-2}
{: .hl-tab-chain}

Read the Status column before the technique names, because many of these were prepared and not done. OBSERVED (33 rows) means a reply, a log or a held file shows the act, failed attempts included. INFERRED (41 rows) means a file, list or script is held and no use is shown. NOT SHOWN (6 rows) means only the agent says it happened.

The confidence is for the technique and its status, and never for a claimed act having happened. Scope names the server. A technique in this table does not make its target a victim.

<details markdown="1" class="hl-teardown"><summary>80 rows covering 73 techniques, with status, scope and confidence</summary>

| Tactic / Technique | Name | Scope | Status | Conf. | Evidence |
|---|---|---|---|---|---|
| Reconnaissance / T1596.005 | Scan Databases | Second server | INFERRED | MODERATE | Third-party port data held as target lists |
| Reconnaissance / T1595.001 | Scanning IP Blocks | Both servers | OBSERVED | HIGH | Port scans; 27-address open-database run, 6 answered |
| Reconnaissance / T1595.002 | Vulnerability Scanning | First server | OBSERVED | HIGH | Site scan and version probes; no flaw shown |
| Reconnaissance / T1595.003 | Wordlist Scanning | First server | OBSERVED | HIGH | Sensitive-path sweeps, storage bucket-name guesses |
| Reconnaissance / T1593.003 | Code Repositories | First server | OBSERVED | HIGH | Public repositories searched for secrets; none shown to work |
| Reconnaissance / T1593 | Search Open Websites/Domains | Second server | OBSERVED | MODERATE | Public classified ads collected by script |
| Reconnaissance / T1589.001 | Credentials | Both servers | INFERRED | HIGH | Stealer-log password lists and a compiled login list held |
| Reconnaissance / T1589 | Gather Victim Identity Information | First server | OBSERVED | HIGH | User names read from one site's user list |
| Reconnaissance / T1589.002 | Email Addresses | First server | INFERRED | MODERATE | 1,000 first.last addresses prepared for the mail run |
| Reconnaissance / T1597 | Search Closed Sources | First server | OBSERVED | MODERATE | Leak forum polled over Tor; it never came back |
| Resource Development / T1588.007 | Artificial Intelligence | Both servers | OBSERVED | HIGH | AI agent driven from a chat bot |
| Resource Development / T1583.003 | Virtual Private Server | Both servers | OBSERVED | MODERATE | Rented servers carried the agent and tools |
| Resource Development / T1588.005 | Exploits | First server | INFERRED | HIGH | 62 files of two public PHP exploit projects |
| Resource Development / T1588.002 | Tool | Second server | INFERRED | MODERATE | Mail-account checker by another author |
| Resource Development / T1587.001 | Malware | First server | INFERRED | HIGH | `spyeye_bot.exe`; control host is a placeholder |
| Resource Development / T1587.004 | Exploits | Second server | INFERRED | MODERATE | Crafted spreadsheet for a mail-gateway flaw |
| Resource Development / T1683.001 | Written Content | First server | INFERRED | HIGH | Lure and pitch mails |
| Resource Development / T1608.001 | Upload Malware | First server | OBSERVED | HIGH | Executables under `/download/`; own request only |
| Resource Development / T1608.005 | Link Target | First server | INFERRED | HIGH | Cloned login page on port 8888; own requests only |
| Resource Development / T1608.005 | Link Target | Second server | INFERRED | MODERATE | Fake verification page behind a tunnel; no visitor |
| Initial Access / T1133 | External Remote Services | First server | OBSERVED | MODERATE | One database, one content system (no login claimed) |
| Initial Access / T1133 | External Remote Services | Second server | OBSERVED | HIGH | 13 no-login services; four of them MODERATE |
| Initial Access / T1078.004 | Cloud Accounts | Second server | OBSERVED | MODERATE | Database logins from repository files used on three databases |
| Initial Access / T1078 | Valid Accounts | First server | OBSERVED | HIGH | Administrator session on Dolibarr |
| Initial Access / T1078.001 | Default Accounts | First server | OBSERVED | MODERATE | Common admin pairs tried, none shown to work |
| Initial Access / T1190 | Exploit Public-Facing Application | First server | OBSERVED | HIGH | Hosting panel, PHP upload, CVE-2025-61922; all failed |
| Initial Access / T1190 | Exploit Public-Facing Application | Second server | OBSERVED | HIGH | Page parameter that returned files |
| Initial Access / T1566.002 | Spearphishing Link | First server | OBSERVED | HIGH | 974 of 1,000 mails taken by own mail server |
| Execution / T1059.001 | PowerShell | First server | INFERRED | HIGH | Kit start-up runs a service stop |
| Execution / T1059.003 | Windows Command Shell | First server | INFERRED | HIGH | Kit order to run a shell command |
| Persistence / T1547.001 | Registry Run Keys / Startup Folder | First server | INFERRED | HIGH | `WindowsCache`; never reached |
| Persistence / T1053.005 | Scheduled Task | First server | INFERRED | HIGH | `MicrosoftEdgeUpdateTask`; never reached |
| Persistence / T1543.003 | Windows Service | First server | INFERRED | HIGH | `WinCacheSvc`; never reached |
| Persistence / T1546.003 | Windows Management Instrumentation Event Subscription | First server | INFERRED | HIGH | `WindowsCacheWatcher_*`; never reached |
| Persistence / T1546.015 | Component Object Model Hijacking | First server | INFERRED | HIGH | Per-user COM redirection; never reached |
| Persistence / T1053 | Scheduled Task/Job | First server | NOT SHOWN | MODERATE | Hourly job to restore a password; claimed only |
| Persistence / T1098 | Account Manipulation | First server | NOT SHOWN | MODERATE | Administrator password overwritten; claimed only |
| Persistence / T1505.003 | Web Shell | Second server | OBSERVED | MODERATE | Shell text stored in a cloud database; never answered |
| Stealth / T1036.004 | Masquerade Task or Service | First server | INFERRED | HIGH | Kit names that look like system items |
| Stealth / T1036.005 | Match Legitimate Resource Name or Location | First server | INFERRED | HIGH | `svchost.exe`, `dllhost.exe` in a cache folder |
| Stealth / T1564.001 | Hidden Files and Directories | First server | INFERRED | HIGH | Kit copy set hidden and system |
| Stealth / T1497.001 | System Checks | First server | INFERRED | HIGH | Virtual machine and debugger checks, on order only |
| Stealth / T1497 | Virtualization/Sandbox Evasion | Second server | INFERRED | MODERATE | Fake page sends scanners to a blank page |
| Stealth / T1027 | Obfuscated Files or Information | Second server | INFERRED | HIGH | AES-encrypted copy of the fake page |
| Stealth / T1684.001 | Impersonation | First server | OBSERVED | HIGH | Lures as internet provider, fine service, parcel firm |
| Stealth / T1070 | Indicator Removal | First server | NOT SHOWN | MODERATE | Login records and actions removed; claimed only |
| Defense Impairment / T1685 | Disable or Modify Tools | First server | INFERRED | HIGH | Antivirus policy values, on order only |
| Defense Impairment / T1686 | Disable or Modify System Firewall | First server | INFERRED | HIGH | `netsh advfirewall`, on order only |
| Credential Access / T1110.001 | Password Guessing | Both servers | OBSERVED | MODERATE | Guesses on admin and search hosts; no account opened |
| Credential Access / T1110.004 | Credential Stuffing | Both servers | OBSERVED | MODERATE | Listed logins tried; none shown to work |
| Credential Access / T1110.002 | Password Cracking | Second server | INFERRED | LOW | Potential capability; cracked list held, by whom not shown |
| Credential Access / T1552.001 | Credentials In Files | Second server | INFERRED | HIGH | 74 key sets of 43 code owners held |
| Credential Access / T1003.008 | /etc/passwd and /etc/shadow | Second server | INFERRED | MODERATE | Requested by script, run not shown |
| Credential Access / T1552.004 | Private Keys | Second server | INFERRED | MODERATE | SSH key requested by script, run not shown |
| Credential Access / T1557 | Adversary-in-the-Middle | Second server | INFERRED | MODERATE | Login-relay kit; local test logins only |
| Credential Access / T1557 | Adversary-in-the-Middle | First server | INFERRED | HIGH | Kit form grabber; never sets the proxy |
| Credential Access / T1539 | Steal Web Session Cookie | First server | NOT SHOWN | MODERATE | Script stored in a site's form fields; claimed only |
| Credential Access / T1056.003 | Web Portal Capture | First server | INFERRED | HIGH | Cloned login form; no password shown typed |
| Credential Access / T1056.001 | Keylogging | First server | INFERRED | HIGH | Kit keyboard logger; no upload wired |
| Discovery / T1087 | Account Discovery | First server | OBSERVED | HIGH | User list read in the administrator session |
| Discovery / T1518.001 | Security Software Discovery | First server | INFERRED | HIGH | Kit lists security products by folder |
| Discovery / T1619 | Cloud Storage Object Discovery | Second server | INFERRED | HIGH | Scripts list a storage bucket with a key |
| Collection / T1213.006 | Databases | First server | OBSERVED | MODERATE | Open database read; one backup archive, owner inferred |
| Collection / T1213.006 | Databases | Second server | OBSERVED | HIGH | Search indexes and cloud databases; one MODERATE |
| Collection / T1213 | Data from Information Repositories | First server | OBSERVED | HIGH | Content system records, drafts included |
| Collection / T1119 | Automated Collection | First server | OBSERVED | HIGH | Scripted bulk download of files |
| Collection / T1005 | Data from Local System | Second server | OBSERVED | MODERATE | Page source and connection settings |
| Collection / T1602.001 | SNMP (MIB Dump) | Second server | OBSERVED | HIGH | Walks with a public community string |
| Collection / T1185 | Browser Session Hijacking | First server | INFERRED | MODERATE | Fake-field files for 14 banks; nothing applies them |
| Collection / T1115 | Clipboard Data | First server | INFERRED | HIGH | Kit reads the clipboard every 10 seconds |
| Command and Control / T1071.001 | Web Protocols | First server | INFERRED | HIGH | `/api/gate.php`, `/api/commands.php`, `/api/upload.php` |
| Command and Control / T1095 | Non-Application Layer Protocol | First server | INFERRED | MODERATE | Length-prefixed messages on TCP 4782 |
| Command and Control / T1573.001 | Symmetric Cryptography | First server | INFERRED | HIGH | AES-256-GCM or repeating-key XOR |
| Command and Control / T1105 | Ingress Tool Transfer | First server | INFERRED | HIGH | `loader.cpp`, source only |
| Command and Control / T1572 | Protocol Tunneling | Second server | OBSERVED | HIGH | Tunnel to a local port, 26 minutes or more |
| Command and Control / T1090.003 | Multi-hop Proxy | First server | OBSERVED | MODERATE | Some requests sent through Tor |
| Impact / T1565.001 | Stored Data Manipulation | Second server | OBSERVED | HIGH | Ransom-note wallet, planted text, sign test entries |
| Impact / T1565.001 | Stored Data Manipulation | First server | NOT SHOWN | MODERATE | Invoice bank details; claimed only |
| Impact / T1657 | Financial Theft | Second server | OBSERVED | MODERATE | Wallet put into a ransom demand; no money shown |
| Impact / T1657 | Financial Theft | First server | NOT SHOWN | MODERATE | Invoice payment diversion; claimed only |

</details>

---

## 8. Infrastructure: Three Rented Servers
{: .hl-tier-2}
{: .hl-tab-timeline}

Three rented servers carried this activity, and each is worth searching for only within its own dates. All sit at ordinary commercial hosts, so a match on the provider or the network says nothing about who is behind it.

| Server | Whose, and when | Confidence |
|---|---|---|
| First server, 169[.]58[.]22[.]7, AS51167 | Carried the shared agent from September 29. Last activity shown to be the users' is December 8, 2026 | HIGH in those dates |
| Older server, 93[.]95[.]227[.]108, AS44925 | Carried the shared agent from about September 20 to 30 | HIGH for September. October 1 to 24 cannot be told. Not theirs from about October 25 (MODERATE) |
| Second server, 169[.]58[.]231[.]209, AS51167 | Run by user 2, with use shown from September 22 to November 15. After about October 4 this rests on chat requests only (LOW) | HIGH that user 2 ran it. MODERATE that the work was mainly for user 2 |

I saw no sign that user 1 used the second server. The two captured servers do touch. The first server was set to accept a key labelled with the second server's name, and no sign-in with it is shown. That ties user 2 to both and is not a sign of joint work.

Their own security was poor (HIGH). Both captured servers left a folder open to the Internet, and all 16 versions of the relay kit carry the same bot token.

I did not check the first server after December 8, 2026, so I do not know whether it changed hands. One later event comes from public records. On December 18 that address served a look-alike of a bank's sign-in page (HIGH). That these two users ran it is LOW to MODERATE. No part of the page is in any held file, no held order asks for it, and user 1 had dropped phishing on December 3. No login is shown taken.

A second look-alike name pointed at the same address on the same day. Its content was never seen, so I do not call it phishing. Both names are in the feed, each with its own action.

---

## 9. Timeline
{: .hl-tier-2}
{: .hl-tab-timeline}

The activity shown to be theirs covers 80 days, and most of the compromised rows date from its first two weeks. Times on the captured servers are server clock, and some records state no time zone.

| Date | Observation |
|---|---|
| August 25, 2026 | The second server is installed |
| September 20, 2026 | Earliest dated activity, with the agent in use on the older server |
| September 22, 2026 | User 2's use of the second server is first shown. A phone server is set up on the older one |
| September 28, 2026 | User 1 asks the shared agent to help user 2, who cannot log in |
| September 29, 2026 | 16 versions of the login-relay kit are made in one afternoon. Open caches are read |
| September 30, 2026 | The agent moves to the first server. Most of the second server's reads and the ransom-note edit carry this date |
| About October 4, 2026 | The second server's held files end |
| November 3, 2026 | A backup archive of one company's software is on the first server. Access is refused from then on |
| November 6, 2026 | On this day and the next, user 2 asks the shared agent what is held on that company |
| November 14, 2026 | The administrator session on a small business's software |
| November 15, 2026 | User 1 orders user 2 removed from the agent |
| November 18, 2026 | The lure mail run, and the date in the trojan kit's documents |
| November 19, 2026 | The site scan of about 980 domains |
| December 8, 2026 | Last activity shown to be the users' |
| December 18, 2026 | The first server's address serves a bank look-alike. Who ran it is LOW to MODERATE |

---

## 10. Threat Actor Assessment
{: .hl-tier-2}
{: .hl-tab-attribution}

The actor is unknown, and I cannot attribute this to any named person or group (INSUFFICIENT, below 50 percent for any name). What the files support is narrower. Users 1 and 2 are two different people (HIGH) who write in French.

I hold no account, hosting or payment record, and those are what would name someone. French is a language and not a country, so I claim no origin.

### Two users, and not shown to be one crew

Both had the same rank in the agent's settings (HIGH), and how they stood to each other is unclear. Each acted as the one in charge, until user 1 ordered user 2 removed. User 1 typed 1,039 messages to the first server's agent against 90 from user 2 (HIGH). Those are messages and not orders, and many are private talk. A third account also used the agent, and I leave it out of this report.

What ties them is one shared agent, help on September 28, a key labelled with the second server's name that the first server was set to accept, and user 2 asking about one of user 1's targets. That shows contact and interest. It does not show shared work.

<figure style="text-align: center; margin: 2em 0;">
  <img loading="lazy" src="{{ "/assets/images/two-users-one-ai-agent/two-users-one-ai-agent-two-strands.svg" | relative_url }}" alt="Two cards side by side, a dashed box under them, and a panel of ties below. Left card, red band: user 1, first server. 4 of the 21 compromised systems and data sets come from this server, which carried the agent both users shared. Right card, red band: user 2, second server. 17 of the 21 come from this server. User 2 ran it (HIGH), the work was mainly for user 2 (MODERATE), and the orders given on it are not held. Dashed box: joint work is not shown; I saw no sign that user 1 used the second server. Grey panel, what ties them: one shared agent, with 1,039 messages to the first server's agent from user 1 and 90 from user 2 (HIGH); help on September 28, when user 1 asks the shared agent to help user 2, who cannot log in; a key labelled with the second server's name, which the first server was set to accept, no sign-in shown; and user 2 asking about one of user 1's targets. The panel ends: that shows contact and interest, not shared work. A footer gives the two server addresses, defanged.">
  <figcaption><em>Figure 1: The 21 compromised systems and data sets split by server, with what ties users 1 and 2. I read the two as separate strands, so what I can say about user 1 and the first server does not carry over to the second.</em></figcaption>
</figure>

Inconsistencies are the facts that speak against a reading.

| Hypothesis | Inconsistencies | Where it stands |
|---|---|---|
| Two users who shared an agent and worked apart | 1, weak | Best fit, and still open |
| One small crew working jointly | 3, two of them weak | Not shown and not ruled out |

I also do not read the agent as a service sold to customers (LOW to MODERATE). No price or invoice was seen and strangers were turned away. The second server's other bots were not tested, so a paying user cannot be ruled out.

### What they were after

Money was an aim of user 1 (HIGH) and probably the main one (MODERATE). User 1 asks for tasks that earn money and asks when payments will arrive. For user 2, money is LOW to MODERATE, and selling or passing on data fits about as well. No money is shown received by either.

User 1 twice told the agent that there was permission or that it was an exercise. I found no contract and no report to a client, and I read the activity as unauthorised (HIGH).

| Hypothesis | Inconsistencies | Where it stands |
|---|---|---|
| User 1 wanted money from fraud | 0 | Leading, MODERATE as the main motive |
| User 1 wanted to sell data or access | 2 | No buyer, price or handover seen |
| User 2 wanted money from fraud | 1 | LOW to MODERATE, not separated from the next row |
| User 2 wanted to sell or pass on data | 2, one of them weak | Fits about as well |
| Either was curious or showing off | 2 for user 1, 3 for user 2 | Held down. No audience seen |

### Operators others have described

In November 2026 SOCRadar described another French-speaking operator, "BabidiGhost", who used the same public AI agent. None of the published indicators that could tell one operator from another was found in the files held from both servers. The agent here carried a different persona (the text that sets its character), and that text did not change between September 22 and November 18.

I read user 1 and the first server's agent as a different operator from BabidiGhost (MODERATE), and I cannot rule out that they knew each other. For user 2 the same reading is only LOW to MODERATE, because the second server's files end about October 4, before most of the vendor's dates, and its persona text is not held. That either user was the same operator, or was BlackHatSect0r, a name the same vendor ties to BabidiGhost, has INSUFFICIENT evidence.

| Hypothesis | Inconsistencies | Where it stands |
|---|---|---|
| Unknown French-speaking users | 0 | Best fit |
| The same operator as BabidiGhost or BlackHatSect0r | 4 for user 1; 1, weak, for user 2 | INSUFFICIENT evidence |
| A clone of that operation | 4 | Held down |
| A friend or customer of that operator | 0 | Nothing points to it and nothing excludes it |
| A false trail laid by a skilled actor | 2 | No evidence for it |

I also read the operators in two other pieces of reporting as different from these users. One is SOCRadar's pair of articles on PHP2Shell (MODERATE). They cover other servers, and none of their files are among those held here. The other is Hunt.io's article of December 21, 2026. There I hold MODERATE for user 1 and the first server, and LOW to MODERATE for the second server, whose files end too early to say more. Acquaintance cannot be ruled out there either.

No overlap in infrastructure qualifies as a link to anyone. A shared public tool, language, provider or network counts as zero.

This is the first report The Hunter's Ledger has published on these users.

### What would move these calls

| Call | What would change it |
|---|---|
| The actor is unknown | Account records from the chat platform, or customer records from the hosting firms |
| Joint work is not shown | A message or file showing user 1 giving, receiving or using work of the second server, or money between the two |
| User 1 had little skill | Messages in which user 1 corrects the agent's technique |
| User 2's skill and motive stay LOW | The second server's own chat logs, or a buyer's message |
| BabidiGhost is a different operator | The vendor checking values from this case against its raw copy |

---

## 11. Indicators of Compromise
{: .hl-tier-2}
{: .hl-tab-indicators}

Hunt with these inside the dates given, and expect few hits, since most of the tools are not shown in use. The full list is in the [indicator feed](/ioc-feeds/two-users-one-ai-agent-iocs.json). It carries 55 operator-side indicator entries, which are 15 file hashes, 3 addresses, 6 names, 5 URLs, 10 file paths, 2 registry values, 1 service, 1 scheduled task and 12 strings.

Four of the six names have a weak or unknown tie to these users, and the feed says so on each. One is the look-alike Microsoft sign-in host, listed at LOW because who runs it is not known. The feed also names two hosts that should never be blocked on its account.

| Indicator | What it is | Confidence | Action |
|---|---|---|---|
| `169[.]58[.]22[.]7` | First server, September 29 to December 8, 2026 | HIGH | Hunt in those dates |
| `169[.]58[.]231[.]209` | Second server, September 22 to November 15, 2026 (after about October 4, LOW) | HIGH | Hunt in those dates |
| `93[.]95[.]227[.]108` | Older server | HIGH | Hunt September 20 to 30, 2026 only |
| `wallet_redirected` | Field in the edited ransom note, from the detection page | HIGH | Search database exports |
| `XSS_PROBE_OK` | Marker of the script-planting tool, not shown sent | HIGH | Search web logs |
| `c02f5ca07ace3d8846d4ac26ff08928798b619d6101bf623634b3cd63e37fbb6` | `spyeye_bot.exe`, not shown run | HIGH | Alert on the file |
| `WindowsCache` | The kit's Run and RunOnce value | HIGH | Hunt. A hit would mean a changed build |
| `WinCacheSvc` | The kit's service name | HIGH | Hunt. A hit would mean a changed build |

The one entry the feed marks BLOCK, the bank look-alike name of December 18, is not in this table. [Section 8](#8-infrastructure-three-rented-servers) gives its limits.

HIGH here means that the value is really in the held files. It does not mean that it was used against anyone. All three addresses are rented and will pass to other customers, so a permanent block would hurt the wrong people.

---

## 12. Detection and Response Guidance
{: .hl-tier-2}
{: .hl-tab-indicators}

Detection helps less here than closing the service (MODERATE). Reading a database that asks for no login looks like normal use, and a copied login used once looks like a normal sign-in.

The [detection page](/hunting-detections/two-users-one-ai-agent-detections/) carries 12 rules, 5 YARA (1 detection, 4 hunting), 5 Sigma (0 detection, 5 hunting) and 2 Suricata (0 detection, 2 hunting). Ten of the 12 are shown to fire. The other two have only been shown to stay quiet.

| Rules | Tested on | Result |
|---|---|---|
| 5 YARA rules | The real files they were written from | Each matches at least one. The relay rule misses 1 of 16 kit versions, and the fake-page rule misses the encrypted copy |
| 3 Sigma rules for web servers | Logs the real server software wrote for test requests | All three match |
| 2 Suricata rules | Captured test traffic | Both alert |
| 2 Sigma rules for the trojan's Windows traces | Ordinary Windows event logs only | Silent. Whether they fire is not tested, because the trojan was never run |

The YARA rules gave no hit on 56,503 Linux files and 34,261 files from public PHP packages, and no Windows files were scanned. None of those files holds `proxy.php?path=` or `captcha.php`, so for the relay rule that silence tests little. Use the Dolibarr rule on Dolibarr hosts only. Where that software sits directly in the web root, the rule sees only six named pages, and their names are generic.

### What to hunt first

- Reads of a database, index or cache from an outside address with no sign-in, listing everything first and then reading samples of up to 100 records from each collection, often up to 10.
- Ransom-note records that name a wallet in added fields. The rule for these is the only one of the 12 I rate for detection. The rest are for hunting.
- Administrator pages requested by a command-line client, and whole file libraries listed in one request.

### Response categories

- Contain by keeping the logs and closing the open service before anything is rebuilt.
- Rotate every login that stood in a code repository, public or private, or in a settings file the service could return.
- Review administrator accounts and recent changes to bank details.
- If a working build of the trojan ever turns up, look for the `WindowsCache` values, the `WinCacheSvc` service, the `MicrosoftEdgeUpdateTask` task and the `WindowsCacheWatcher` event pair.

---

## 13. Recommendations
{: .hl-tier-1}
{: .hl-tab-indicators}

[Section 2](#2-what-owners-should-check-close-and-change) lists the steps. Fix access before buying detection, since requiring a login on data services and keeping logins out of code repositories together cover 19 of the 21, one of them on the agent's word. As general advice from one set of targets, some of them possible decoys, that order is MODERATE.

---

## 14. Confidence Summary and Evidence Gaps
{: .hl-tier-2}
{: .hl-tab-confidence}

The way in and the false success reports are the firmest parts of this case. Everything about user 2's skill and motive is the weakest.

| Claim | Confidence | What would change it |
|---|---|---|
| 15 of the 21 stood open with no login (one of them claimed), 3 opened with logins from repository files, and no known flaw is shown to have opened any | HIGH | Owners' logs showing another way in |
| A login would have closed the way in for 16 of the 21, one of them claimed | HIGH as a count | Owners' logs, or a login already in place on the content system |
| 4 of the 21 come from the first server and 17 from the second, and joint work is not shown | HIGH | A message or file showing user 1 using work of the second server |
| The second server was run by user 2 | HIGH | Hosting records naming someone else |
| Users 1 and 2 are two different people | HIGH | Chat platform records showing one person behind both accounts |
| The agent reported success it did not have, on both servers | HIGH | Raw replies that bear out the contradicted claims |
| One ransom note was changed to name a different wallet | HIGH | A raw read showing that it was not changed |
| The health and bank data was held, and is not shown taken by these users | HIGH | A download record showing they took it from the owner |
| The activity shown to be theirs runs from September 20 to December 8, 2026 | HIGH | A held record of theirs outside those days |
| Money was an aim of user 1 | HIGH | Full messages showing that the requests for money were not meant |
| Money was user 1's main motive | MODERATE | A buyer's message, or an audience for the results |
| User 1 had little attack skill, and the agent let that user try many targets | MODERATE | Messages in which user 1 corrects the agent |
| Up to 9 of the 15 open systems were decoys | MODERATE | An answer from the owners or their network providers |
| Data or logins were taken from 14 of the 21, with personal data shown at five of them | MODERATE | Owners' logs |
| One company's business software was compromised | MODERATE | That company's own logs of November 2 and 3, 2026 |
| User 1 is a different operator from BabidiGhost | MODERATE | The vendor checking these values against its raw copy |
| These users ran the bank look-alike page of December 18 | LOW to MODERATE | The first server's key history after December 8, or the page's source |
| The agent made the work faster or wider | LOW to MODERATE | A comparable case without an agent |
| User 2's motive was money, or user 2 had little attack skill | LOW | The second server's own chat logs |
| Bank details were changed at one company | LOW | Its invoice records for November 2026 |
| A named actor did this | INSUFFICIENT | Account, hosting or payment records |

### The gap that matters most

The orders given on the second server are not held, and 17 of the 21 came from there. So the clearest picture I have, a low-skill user carried by an agent, describes the server where less was opened. An able user using the agent as cheap labour remains possible for user 2.

### What is missing

- The agent's replies in the chat are mostly not held, and long chat messages are cut short.
- The first server was not checked after December 8, 2026. Its key history would show whether it changed hands.
- No owner was asked, so decoys and real systems cannot be fully told apart. Their answers would settle it.
- Who paid for the servers and the AI service cannot be told without the providers' records.
- How rare the agent's persona text and the relay kit's layout are was not measured, so I give this activity no tracking name.
- For the look-alike sign-in host, 0 of 92 VirusTotal engines flagged it on September 7, 2026. That is before the first dated activity and clears nothing. I did not check its past addresses or network owner.

### The source base

Most of this rests on files the users left open on their own two servers, which is strong evidence for what was read and weak evidence for who was behind it. The comparison with BabidiGhost leans on one vendor, whose raw files are not public. If the files are not a fair picture of the activity, every share in this report would shift, and only the owners' own logs could show that.

---

## 15. References
{: .hl-tier-2}
{: .hl-tab-confidence}

These are the outside sources behind the comparisons above. I read none of them as describing this case.

### AI agents run by criminals

- SOCRadar (2026): "[BabidiGhost: An AI-Augmented Cybercrime Operation](https://socradar.io/blog/babidighost-ai-augmented-cybercrime/)" - a French-speaking operator using the same public agent, November 20, 2026.
- SOCRadar (2026): "[BabidiGhost Metabase Takeovers: Inside the Actor's Second Server](https://socradar.io/blog/babidighost-metabase-takeovers/)" - includes an invented result by the agent, November 27, 2026.
- SOCRadar (2026): "[Discernment Deleted: Inside the Operation Server of BlackHatSect0r && DXQRTXX](https://socradar.io/blog/blackhatsect0r-dxqrtxx-operation-server/)" - a crew the same vendor ties to that operator, September 16, 2026.
- The Hacker News (July 31, 2026), on Unit 42 research, and ThreatDown (September 22, 2026) - agents taking orders through a chat bot.
- Hunt.io (2026): "[AI Agents Targeted 130+ US and European Aerospace & Defense Suppliers](https://hunt.io/blog/ai-agents-targeting-aerospace-defense-suppliers)" - the operator's own automated reports ran ahead of their evidence, December 21, 2026.

### Overstated results and low-skill users

- Anthropic (November 13, 2025), report on an AI-orchestrated espionage campaign - the agent often overstated findings and occasionally made up data.
- Microsoft (December 23, 2026), "Behind the prompts" - agents that fabricate results.
- OALABS (June 16, 2026) and Cisco Talos (August 4, 2026) - users with little skill working through an agent.

### Other operators and older reporting

- SOCRadar (2026): "[PHP2Shell Exploit Tooling Found on Exposed Attacker Server](https://socradar.io/blog/php2shell-exploit-tooling-attacker-server/)" - October 22, 2026.
- SOCRadar (2026): "[PHP2Shell Exploited by AI Agents from Day One: Inside a Credential-Harvesting Campaign](https://socradar.io/research/php2shell-ai-agents-credential-harvesting/)" - read here as a separate operator.
- Krebs on Security (January 10, 2017) and CSO Online (January 9, 2017) - rival crews replacing or deleting each other's ransom notes.

### Standards

- MITRE ATT&CK Enterprise: [attack.mitre.org](https://attack.mitre.org/)

---

© 2026 Joseph, The Hunters Ledger. Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), free to republish and adapt, including commercially, with attribution to The Hunters Ledger and a link to the original.
