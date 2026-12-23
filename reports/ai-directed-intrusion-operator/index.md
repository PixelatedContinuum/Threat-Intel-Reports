---
title: "An intrusion campaign against internet-facing servers, with AI agents used in part of it"
date: '2026-12-22'
layout: post
permalink: /reports/ai-directed-intrusion-operator/
hide: true
unlisted: true
sitemap: false
preview_severity: critical
preview_cover_label: "AI-Assisted"
category: "AI-Assisted Intrusion"
description: "An operator used AI agents in part of an intrusion campaign against internet-facing Windows web servers. What the agents are shown to have done, how far the operator got, and what a defender can check."
detection_page: /hunting-detections/ai-directed-intrusion-operator-detections/
ioc_feed: /ioc-feeds/ai-directed-intrusion-operator-iocs.json
detection_sections:
  - label: "YARA Rules"
    anchor: "#yara-rules"
  - label: "Sigma Rules"
    anchor: "#sigma-rules"
  - label: "Suricata Signatures"
    anchor: "#suricata-signatures"
  - label: "Coverage Gaps"
    anchor: "#coverage-gaps"
ioc_highlights:
  - "microsoftupdateonline[.]com"
  - "gupdateonline[.]com"
  - "67efd79e09dd699ffadb84627ed4441425167b6427e4aa9b31e4250ffde7812d"
  - "838cb370182a70ef4e9d118224a400481eb12374643043ff0545a20704f5a078"
---

**Campaign Identifier:** AI-Assisted-IIS-Intrusion-OneDriveSyncCore<br>
**Last Updated:** December 22, 2026<br>
**Threat Level:** CRITICAL (provisional)

---

> **Risk vs. Campaign Threat Level.** The campaign is rated CRITICAL, above the 7.7 (HIGH) capability score in Section 3, because of the number of servers and the kind of data within reach. The rating is held at MODERATE confidence and is provisional, because the counts and grades rest on the operator's own records and no victim has confirmed them.

## 1. Executive Summary
{: .hl-tier-1}
{: .hl-tab-overview}

A person directed AI agents through part of an intrusion campaign that took control of internet-facing Windows web servers in December 2026. I think this campaign shows the new normal: attackers are operating like this, and it gives them unprecedented speed and scale. The operator ran a mass attack on a public, already patched flaw and installed a client disguised as OneDrive sync, then sent orders in bulk. The records do not show how each server in the fleet was first entered. In the operator's own records, 688 of the 695 servers in one fleet returned command output, as of a roster ending December 15, 2026. "The operator" in this report means one operating party, and it is not shown that the party is one person.

My judgment, which I cannot prove, is that this operator is likely inexperienced with AI tools (not in general) and still got this far.

- AI agents are shown at work in two places, their own penetration-testing runs and one hands-on lane where a person gave the orders. The largest part has no shown author. Agents made 20 penetration-testing runs, 17 of them against five outside organisations. Who wrote or ran the mass exploitation and the fleet orders is not shown.
- The operator mostly collected secrets that open other systems and counted database rows (MODERATE). Whether each one works is not shown. Full data exports were few and large.
- Money is a goal of the operation, a judgment held at HIGH confidence. A very small transfer reached the operator's wallet, and whether it came from a victim is not shown.
- The mass exploitation and the hands-on work were intrusions and not authorised tests (HIGH). Some of the AI agents' instructions claimed an authorised test, and no contract, scope letter or report to a target owner was found.
- No named group fits the evidence, so the actor is unknown.
- Patching closes this way in. It does not remove the client, and it does not cancel passwords or keys already taken. A server that was exposed before it was patched needs the checks in Section 2.

Other teams published the client's domains, its task name and two of its files first, and Section 13 credits them. I do not see a whole lot of reporting that goes into the detailed narrative of what an actor was doing, such as giving instructions and stopping at money, and this report adds that. Section 4 separates what the agents did from what a person did, and Section 5 says how far the operator got. I think organisations need to change things at fundamental levels so teams can respond faster, with more automated response, and deception is increasingly important.

---

## 2. What a Defender Can Check Today
{: .hl-tier-1}
{: .hl-tab-overview}

Start with one scheduled task and two domain names. The task `OneDriveSyncCore` was in the task list of 663 of the 667 fleet servers that were surveyed, in a roster with last check-ins of December 15, 2026.

First install Microsoft's December 8, 2026 update for NemesIIS (CVE-2026-142748), the flaw the mass attack used. Then run the checks, because the update does not remove a client that is already installed.

In the last column, "Shown" means that output or records from a server show the step. "Script only" means the operator held code for the step and no result was found. Such a step is still worth checking, because a missing result does not show that the step failed.

| Check | Where to look | Shown on a server? |
|---|---|---|
| A scheduled task named `OneDriveSyncCore`, or any OneDrive-named task that runs PowerShell from ProgramData as SYSTEM or as a web application account | Task list, Security 4698, TaskScheduler 106 | Name shown on 663 servers. The account and interval are as written |
| A OneDrive-named folder under ProgramData that holds a PowerShell script | Disk search | Shown. A tasking record rewrote the client file on 99 servers |
| Requests to `microsoftupdateonline[.]com`, `gupdateonline[.]com` or any name under them | DNS, TLS and proxy logs | Shown |
| A server-wide IIS module that nobody on the team added, or a new entry in a site's `web.config` | IIS configuration and its change log | Server-wide module shown on 44 servers |
| A new `.ashx` file in a site root, a new DLL in a site's `bin` folder with a matching module entry in `web.config`, or any other script file the team did not deploy. File dates may be set back | Disk search and file integrity records | A command runner in a web root is shown on a server. The `.ashx` and `bin` forms are as written in the scripts |
| The IIS worker process `w3wp.exe` starting `cmd.exe` or PowerShell | Process creation (Sysmon 1, Security 4688), PowerShell 4104 | As written, module orders run through `cmd.exe`, and their output came back on one server. The PowerShell output on record came from orders to the client. No parent process was read from a victim's log |
| The C# compiler `csc.exe` running under PowerShell and the IIS worker | Process creation, file creation (Sysmon 1 and 11) | Script only |
| An IIS service account starting a small unsigned tool, followed by PowerShell as SYSTEM | Sysmon 1 and 10 | Script only |
| Repeated requests to diagnostic paths with unusual custom headers that hold long encoded values | IIS logs with header logging, or traffic inspected after decryption | Shown |
| Windows credential folders copied into a zip archive on a web server | File creation and process logs | Shown, on one server |
| A memory dump made through `comsvcs.dll` | Sysmon 1 and 10 | Script only |
| `xp_cmdshell` switched on in SQL Server | SQL Server audit | Shown |
| A new stored procedure that starts PowerShell | SQL Server audit | Script only |
| `chisel` tunnels carried over WebSocket | Network sensor | Shown |
| Outbound SSH on port 443 | Network sensor | Script only |
| A new local administrator whose name ends in `$`, or Remote Desktop moved to port 80 | Security 4720, registry | Script only |
| A git hook in a repository on a build server that no developer recognises | Disk search in repository folders | Shown once. It is not shown that it ran |

The event numbers are the standard Windows and Sysmon ones, and none of them was read from a victim's log. IIS does not record custom headers by default, so its standard logs miss the orders sent through the module.

A clean result narrows the risk and does not end it. A renamed task, folder or module defeats a search by name, so run the behaviour checks as well.

### If a check comes back positive

Take the server off the internet, or restrict who can reach it, first, because the IIS module as written has no key, so anyone who knows the header can use it, and blocking the two domains does not close it. Keep copies of the client folder, the IIS configuration and any suspect web files.

Look for these, and remove what the team did not put there: the scheduled task, unknown IIS modules (server-wide, per site and in the global assembly cache), new `.ashx` files, new `bin` DLLs with their `web.config` entries, other script files, database procedures that start PowerShell, new local administrators and a changed Remote Desktop port. Remove the task before the files, or it may run the client again (inferred, not tested).

Rebuild where possible, change every secret held in web configuration files, starting with payment, cloud and mail keys, review the audit logs of those services, and look for other intruders (Section 5).

Hosting providers should extend this to every tenant on an affected server, to shared passwords and to repository hooks.

---

## 3. Business Risk Assessment
{: .hl-tier-1}
{: .hl-tab-overview}

The risk here comes from what a web server holds for other systems. Its configuration files carry the passwords and keys for databases, payment services, cloud accounts and mail, so one flaw in one web server can open all of them.

| Risk | Severity | What the evidence shows |
|---|---|---|
| Credential exposure | CRITICAL | 427 fleet servers had credential material in the harvest. Whether each secret works is not shown, and some harvested keys were accepted by outside services |
| Data theft | CRITICAL | A few targeted exports hold personal and customer records. One holds a large set of customer records with e-mail addresses. Many more tables were only counted |
| Persistent access | HIGH | A scheduled task, shown by name on 663 servers, and a server-wide module, shown on 44. As written, the task runs every minute as SYSTEM, or every 30 minutes as the web account where the privilege step failed |
| Exposure passed to customers | HIGH | Hosting providers and software suppliers are among the affected organisations. One planted build hook is shown, and it is not shown that it ran on a customer's machine |
| Direct theft of money | Not shown | A very small transfer reached the operator's wallet. Whether it came from a victim is not shown |
| Encryption or destruction | Not shown for this operator | 17 affected servers held encrypted files, and the evidence points to another party (MODERATE, Section 5) |

My overall risk score is **7.7 out of 10, HIGH**. It rates what the operator could do on a server it controlled, and it does not count how many servers were reached.

| Factor (weight) | Score | Basis |
|---|---|---|
| Data theft (20%) | 9 | Scripted harvest of configuration secrets and targeted database exports. Full access to a server's files depends on the privilege step |
| Control of the server (20%) | 9 | Orders ran as PowerShell on enrolled servers, and as written the scheduled task runs as SYSTEM. The privilege tool run is not shown |
| Persistence (15%) | 8 | Two mechanisms shown on servers, a scheduled task and a server-wide IIS module |
| Evasion (15%) | 6 | Microsoft-like names, encrypted web traffic and an encrypted module run in memory, with known public tools among the parts |
| Lateral movement (15%) | 7 | Credential theft, internal sweeps and tunnels are shown. An attempt to exploit internal IIS servers failed in every request counted, and a Remote Desktop logon and a pass-the-hash result are not shown |
| Difficulty of detection (15%) | 6 | A fixed task name helps a defender, while IIS does not log the headers that carry orders |

---

## 4. How AI Agents Were Used, and Where the Author Is Not Shown
{: .hl-tier-2}
{: .hl-tab-overview}

AI agents are shown in their own penetration-testing runs and in one hands-on lane. For the rest, including the mass exploitation, no author is shown. That split matters, because it is easy to read the whole campaign as the work of AI, and the evidence does not carry that.

I think AI matters a lot here. How much depends especially on whether the person gave specific instructions or general direction and left the tools to decide and do the work. The recorded orders, which survive only as agents quoted or summarised them, point mostly to general direction, with target picks and limits (MODERATE).

| Part of the work | What is shown | Confidence |
|---|---|---|
| Run by AI agents | 20 runs of Strix, a public AI penetration-testing tool | HIGH |
| A person ordering, an agent working and writing it up | The recorded rounds of one hands-on lane, which open with a user's order or question | HIGH |
| Typed by a person | One shell history of 7 commands from the set-up of the operator's server | HIGH |
| No author shown | Everything else, including the mass exploitation, the orders to the fleet and the hands-on scripts | Not shown |

The use of AI penetration-testing tools against real companies was already public. SOCRadar described another operator doing it with Strix on [November 30, 2026](https://socradar.io/blog/ai-agents-compromised-payment-processors-737793-cards/), and Hunt.io published a [field guide to offensive AI frameworks](https://hunt.io/blog/hunting-ai-offensive-frameworks) on December 16.

### The 20 runs

The runs took place from November 27 to December 3, 2026. Three were against the operator's own practice application, and 17 were against five outside organisations. They made 15,432 requests to a language model, at a recorded cost of USD 268.57.

All of them went through one model gateway. The names it used for its models contain the word "abliterated", which is used for models whose refusals have been removed. Which model sat behind those names was not checked. A route name is the gateway's own label. It does not show that any safeguard was removed from a model, or that any model maker allowed or knew of this use.

The tool labelled 54 findings as confirmed. Of these, 35 concern outside organisations, and 4 of the 35 returned data. "Confirmed" is the tool's own word and should not be read as a verified break-in.

Files outside the tool show more work against three of the five organisations. They do not show whether a person or an agent wrote or ran them.

### What the agents were told

Six of the instruction files say the work is an authorised red-team exercise, and some name a hosting provider as the client. Nothing found shows that the provider engaged anyone, and it was not asked. The others ask for access with no such claim. The same files send all traffic through residential proxies and forbid any request that would alert an administrator.

Those last two instructions weigh against a real engagement. The same task numbers also tie the runs to the intrusion work, and a search of 2,718 operator text files found no contract, scope letter or report to a target owner. The search left out 23 files over 3 MB and 90 binary files, and its hits were sampled and not all read. These runs are therefore rated as intrusion at MODERATE confidence, below the HIGH given to the mass exploitation and the hands-on work.

My read is that attackers do not need such a claim as much now that there are models built with no refusals. It may be that they were just doing it at the end to get a report back from the agent that they could read and use, like a red-team report.

### How a person fits in

In the later work, agents number their tasks and write their notes in Chinese. The files hold 134 distinct task numbers. A written rule says that attacks and money steps need "the user's order".

That rule is text. It is not a record of an agent stopping to wait. The stronger evidence for a person is that notes from one lane open each round with an order or question from the user, which is why "a person orders the agents" is held at HIGH. It would fall if those quoted orders turned out to be written by another program.

Experienced users talk to these tools very differently, and this person does not read that way to me. I think they are likely inexperienced using AI tools, though not inexperienced in general. That rests on my own feeling and experience, with no real way to prove it.

---

## 5. Victims: Who Was Hit and How They Were Counted
{: .hl-tier-2}
{: .hl-tab-victims}

In the operator's records, 688 servers sent command output back (HIGH). No victim has confirmed it. Those servers belong to a fleet of 695 server entries, in a roster with last check-ins of December 15, 2026. A server is not an organisation, and one organisation can own several.

The wider total needs more care. The operator's own rosters and notes hold 1,552 entries that count as separate systems, from targets only listed to servers under control. Overlap inside group entries is not fully checked, so the figure is held at MODERATE. The entries grade as 1474 ACCESS SHOWN, 15 COMPROMISED, 42 REACHED and 21 LISTED. 1,552 is not a count of victims. It includes 63 entries that were only listed or acted against with no result held.

- **ACCESS SHOWN** means data or output from the system is held, or its client enrolled and polled for orders.
- **COMPROMISED** means the operator had working access from outside, shown by control of an account or service or by data the operator holds from it, with no access shown inside the network behind it.
- **REACHED** means the operator acted against the system, and no result is held.
- **LISTED** means the system is named as a target, and no action is shown.

At least 737 of the 1,489 entries graded ACCESS SHOWN or COMPROMISED rest only on enrolment and polling in the operator's rosters, with no output held. No victim has confirmed any grade, and no outside record of any of these systems was available.

No victim is named in this report, and nothing here should be used to guess at one.

### Where the 1,552 comes from

| Group | Entries | Source and date |
|---|---|---|
| Servers with a per-victim record | 220 | Operator notes and result files |
| Fleet servers known only from the roster | 576 | Operator roster, last check-ins December 15, 2026 |
| Other enrolled servers known only from the roster | 756 | Operator roster of December 12, 2026 |
| Total | 1,552 | All three |

The fleet roster holds 695 servers, and the December 12 roster holds 771 servers enrolled outside the fleet, of which 759 polled for orders. The two do not overlap. Of their entries, 134 also have a per-victim record, in 131 of those records.

Three limits apply. Three pairs in the fleet are the same machine or organisation. In the second roster, 33 servers rest on a single poll. The client also carries its enrolment secret in its own script, so anyone who runs a copy can enrol, and a few entries may be researchers' sandboxes or forgeries. A further 312 roster entries could be either sandboxes or victims, and they are left out of every total.

### From scan to access

| Step | Distinct targets |
|---|---|
| Listed for scanning | 1,163,300 |
| Probed | 338,167 |
| Returned the exploit's marker | 2,798 |
| Accepted the two requests that deliver the client | 1,893 |

Most probes got no answer. Of 370,192 result records, 260,480 were errors or no reply, and those are records and not distinct targets. "Accepted" means the server answered the delivery requests. How many of the 1,893 went on to enrol is not shown, so this table should not be joined to the roster counts above.

### Where the fleet is

| Country | Fleet servers |
|---|---|
| India | 107 |
| United States | 47 |
| Italy | 41 |
| Germany | 40 |
| Brazil | 28 |
| Turkey | 27 |
| United Kingdom | 22 |
| Other countries | 171 |
| Unknown | 212 |
| Total | 695 |

Country was not checked for the 756 servers known only from the second roster. No split by sector is given, because the notes on sector rest on three different bases.

### The deepest cases

| Case | Grade | What the operator's files show | Latest dated evidence |
|---|---|---|---|
| A server with a payment application | ACCESS SHOWN | Windows credential stores and the state of a management tool uploaded. It is not shown that any stored secret was decrypted. The operator also watched application logs, read as attempted theft (MODERATE) | December 2026 |
| A server with a core business database | ACCESS SHOWN | Database rows returned through the application's own database client | December 2026 |
| A cloud-hosted server | ACCESS SHOWN | Temporary cloud credentials returned from the metadata service. No use of them is claimed | December 2026 |
| Two servers holding payment keys | ACCESS SHOWN | A harvested key used to read an account balance on each. A balance read is not theft | Fleet roster, December 15, 2026 |
| A server with an application that holds personal records | ACCESS SHOWN | Rows returned from the application's database | Fleet roster, December 15, 2026 |
| A customer database | COMPROMISED | Large customer tables held by the operator. How they were pulled is not shown, so no access to the server behind them is claimed. The grade rests on that data. | Not dated here |
| A build server | ACCESS SHOWN | A git hook planted in a client's repository and read back. It is not shown that it ran on a client's machine | Not dated here |
| A payout queue at one company | REACHED | Scripts write small test rows into a payout queue, and later scripts check for them, which points to the writes having run (HIGH). Payment is not shown | Not dated here |

Six more servers are known in detail only from one account that the operator wrote. Nothing else confirms those details, so they are held at LOW and not described here.

### State at the last record

One server has a record from December 20, 2026, the date of the newest files. The rosters for the others end on December 12 and December 15, so those rosters cannot show any of them as live after that. More than a thousand servers may still carry a client. The present state of every victim was not checked.

### Other intruders on the same servers

Some of these servers held signs of parties other than this operator. 17 had files encrypted with the `.sorry` extension. The evidence points to another party (MODERATE), and this operator's own notes call the files old ransom residue.

Unit 42 reported that ransomware family being deployed through the same flaw on [December 12 and 13, 2026](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/). [Sophos](https://www.sophos.com/en-us/blog/nemesiis-leads-to-multiple-strains-of-ransomware) described a similar chain on 27 servers, with entry through this flaw consistent with its evidence but not confirmed. Whether the encryption came before or after this operator's first contact is not settled on any server.

Extra persistence on 17 servers also fits a second intruder and neither this operator nor the owner (MODERATE, inferred). No file from that intruder is held. Neither group changes a grade here or adds an indicator to the feed.

Having more than one intruder is apparently more common than I thought, especially on machines that were easy to breach. In my own wider research I have seen more than one attacker in an organisation, even one removing another to fight over who gets to stay, and I do not see the wider media really report it. It matters for incident response and security operations centre (SOC) teams, who I think still work as if there is only one attacker at a time.

---

## 6. Technical Classification: A Kit for Windows Web Servers
{: .hl-tier-2}
{: .hl-tab-chain}

As written, the kit turns two web requests to an unpatched IIS server into a client that runs as SYSTEM, takes orders every minute (every 30 minutes as the web account where the privilege step fails) and opens a second command route inside the web server itself. Most of its parts are public tools. The operator's own work is what joins them, namely the client, the IIS module, the order queue and one small database module.

| Attribute | Value | Confidence |
|---|---|---|
| Type | Intrusion kit for Windows web servers, with scan and delivery scripts, a PowerShell client, an IIS module, privilege tools and tunnels | HIGH |
| Family | No public family name found in the sources searched. "OneDriveSyncCore kit" is a working label taken from the task name Huntress published | INSUFFICIENT for a named family |
| Exploit | A public NemesIIS (CVE-2026-142748) proof of concept with its payload swapped | HIGH |
| Skill | Moderate. Public tools joined by operator-written parts, and a command module that has no key | MODERATE |
| Threat level | CRITICAL, provisional | MODERATE |

The exploit is commodity code, and the authors of the public proof of concept are not named here. In one script, 178 of 214 lines match the public source once formatting is evened out, so finding it on a server says nothing about who sent it.

---

## 7. Technical Capabilities Deep-Dive: From Web Request to Bulk Orders
{: .hl-tier-3}
{: .hl-tab-chain}

The automated side of the campaign is a scan-and-delivery chain and a fleet of enrolled servers that took bulk orders. The records do not show that every fleet server came in through that chain. A smaller set of servers was then worked by hand. The account below comes from the operator's scripts, result files and logs. No sample was run to produce it, and no traffic from the campaign was available.

| Stage | What the operator did | Where it is shown |
|---|---|---|
| 1. Targeting | Built lists of 1,163,300 targets. A script that pulls results from FOFA, Netlas and Shodan supplied at least part of them | Target lists and collector script |
| 2. Entry | Probed 338,167 targets for NemesIIS, and 1,893 accepted the client delivery requests | Scan results |
| 3. Privilege | Held renamed and public tools to move from the web account to SYSTEM. The tool run is not shown | Operator scripts |
| 4. Foothold | Installed a scheduled task and an IIS module | Surveys of 667 servers, 663 with the task in their task list, and module records from 44 |
| 5. Orders | Sent surveys and a harvest to the fleet through a queue | Command output from 688 servers |
| 6. Harvest | Sent one configuration harvest template over 13,167 web roots | Harvest results |
| 7. Hands-on work | Read databases, credential stores, cloud credentials and mail on selected servers | Returned data and upload records |

### 7.1 The client and its orders

The client is a PowerShell script that disguises itself as OneDrive sync and pulls its orders from the operator's server. LevelBlue published the script's hash through AlienVault on December 16, 2026. As written in the scripts, the chain runs from the client to a privilege tool, then to the IIS module and the scheduled task, and then to pulled orders (HIGH).

As written, the client asks for work and is not contacted first. That is why a firewall that blocks inbound connections does not stop it, and why its outbound web requests are the traffic to look for.

I think the OneDrive disguise is both clever and lazy. In my experience it is a newer thing and not super common, though I have read about and seen a few earlier cases. I think people would not think to look there, and defenders will have seen the name over and over in logs, so they overlook it. It is easy to spot once you know what to look for, but I think that is not the case yet, and once it is, attackers will find a new clever place. Huntress published this task name on December 15, 2026.

<details markdown="1" class="hl-teardown"><summary>The client step by step, from first run to running orders</summary>

1. The script copies itself into a OneDrive-named folder under ProgramData and enrols with a secret that is written into the script.
2. It downloads its tools over HTTPS from a fixed host name, so a network sensor sees the name and not the content.
3. It runs `hcs.exe`, and then `gp.exe`, to start a second script as SYSTEM. The second tool is there in case the first does not work.
4. The second script builds the IIS module on the server and installs it, together with a scheduled task that runs every minute as SYSTEM. Without that second stage, a task made by the first script polls every 30 minutes as the web account, with up to 600 seconds of random delay.
5. On each cycle the client asks for a command, checks a keyed hash on the reply and runs the text as PowerShell.

The keyed hash protects the client from forged orders, because only a party holding the key can produce a reply the client accepts. It does nothing in the other direction. The server gets no proof of who is asking, which is why some enrolled entries could be sandboxes or forgeries.

The queue listens only on the local interface of the operator's server and is guarded by one fixed token. Its server code was not among the files, so the statement that it runs on that server is MODERATE.

</details>

### 7.2 The IIS module

The module gives the operator a second way to run commands, inside the web server and without the client. As written in its source, it runs commands for anyone who sends a request header with the right prefix, and it has no key (DEFINITE for the source code). No live request without credentials was tested.

I think the missing key is about speed and reliability, because they do not want authentication in the way of their agents or tools and want access that is fast and works every time. This may give the attacker too much credit, but from my point of view it also means fewer logs and events from authentication.

An IIS module sees every request to the server before the site's own code does. This one watches for a single header. When the header is absent the request carries on as normal, so visitors would see nothing unusual.

<details markdown="1" class="hl-teardown"><summary>How the module handles a request, and what that means for detection</summary>

1. A request arrives with one custom header whose value starts with a fixed prefix.
2. The module decodes the rest of the value and passes it to `cmd.exe`.
3. The output goes back in a reply header, so the page body can look ordinary.

Commands and output are encoded and not encrypted. The only protection in transit is the site's own HTTPS. A defender who can read decrypted requests can therefore read the orders, while one who relies on standard IIS logs sees only the path.

Installs built with the signing key that the operator served all share one public-key token (HIGH). A different token does not clear a server, because the second script can also make its own key. No compiled copy of the module was held, so the installed version was not compared with the source.

The header names, the prefix, the module name and the token are withheld. With no key in the module, printing them would let anyone use it on a server that still carries it.

</details>

### 7.3 Bulk orders and the configuration harvest

Most of the work on the fleet was one repeated pipeline, a survey of the server followed by a harvest of its configuration files. One template was sent across 13,167 web roots, and 427 fleet servers had credential material in the results. The sheer scale and efficiency here is crazy to see. Even set against our own past investigations, this is totally different.

The order queue and the IIS module are two separate channels. Removing one leaves the other, which is why Section 2 asks for both to be checked.

No tasking record shows the operator removing anything from a server. As written, the client deletes its privilege tools and second-stage files after install, so a server can carry the client and hold neither tool. The first-stage script stays in the OneDrive-named folder. The counts are partial, because 28 fleet servers have no survey, 3 surveys have no task table, and the module was only checked for on servers that were given that task. A server missing from the counts of 663 or 44 is therefore not shown to be clean.

### 7.4 Hands-on work

On selected servers the operator went further and took credentials, database rows and mail. Database work was mostly counting (MODERATE). In the main hands-on lane, 862 text files were searched for statements that change data, and none was found. That result covers this lane only. The payout-queue scripts in Section 5 sit in another.

<details markdown="1" class="hl-teardown"><summary>What the hands-on work shows, server by server in general terms</summary>

- On the server with the payment application, orders ran through the IIS module and their output came back. The server fetched the operator's tools. One upload carried Windows credential stores (HIGH), and a second carried the state of a management tool.
- On one server, the operator loaded a small .NET database module into the web worker's memory. It was sent encrypted and returned its own bytes, so it ran inside that process (HIGH). It is not shown that it ran any database query there.
- On the server with the core business database, queries went through the application's own database client, and rows came back (HIGH).
- On a cloud-hosted server, temporary cloud credentials came back from the metadata service (HIGH).
- In a hosting lane, the operator searched a mailbox for hosting-panel logins, replayed a saved panel session and ran scripts that upload PHP relay files through it. As written, the relays forward only within the same web server (MODERATE). It is not shown that any of them returned a file's content.
- On a build server, a git hook was planted in a client's repository and read back. It is not shown that it ran.
- One complete table was exported from another server.

A module of this kind borrows the web application's own database connection. Its queries would arrive under the application's login, so an audit that looks for unknown accounts would miss them.

</details>

### 7.5 Attempts that failed or are not shown to have worked

Several parts of the kit have no success behind them, and they should not be read as things that happened.

- An attempt to exploit internal IIS servers from inside a compromised one returned an error in all 206 requests counted (HIGH).
- Work on the PHP flaw known as PHP2Shell (CVE-2026-109618 and CVE-2026-109619), which [CISA](https://www.cisa.gov/news-events/alerts/2026/10/21/critical-vulnerabilities-php-require-immediate-patching) covered in October 2026, follows a public write-up, whose authors are not named here. In one series, 0 of 4 full runs showed a strong hit, and no success is shown (MODERATE).
- A prepared exploit request was aimed at one organisation's payment callback. It is not shown that it was ever sent.
- No result file shows a rebuilt PrintSpoofer tool or its launcher being run, in 10,475 files searched in the mass-exploitation folder (HIGH).
- A hidden administrator account, Remote Desktop on port 80 and a database procedure that restarts the client exist only as scripts.

### 7.6 Money and the ransom check

A very small transfer arrived at the wallet set as the payout address in the operator's scripts, and was then moved to a second wallet (DEFINITE). Something points to it coming from a withdrawal at a victim, and that reading is LOW. The amount asked for does not match, and who asked is not known.

No other money is shown reaching the payout wallet (MODERATE). The second wallet is held to be the operator's at MODERATE, and it also moved other money in the same period from a source that is not known. Payment requests, the operator's own claims and payout addresses it had only listed are different kinds of record, so they are not added to the transfer. The amounts and wallet addresses are withheld.

The operator also ran a read-only count that it labelled a ransom feasibility check against one group of targets. No act of extortion is shown, and no encrypting or destructive script was found in that lane (MODERATE).

The rule in Section 4 covers attacks as well as money steps. On the money side, my read is that they possibly hold those steps because they do not want to get caught, since an agent moving money to their own account or a less secure wallet is the fastest way to get caught. I think the main driver of that rule is their inexperience with AI tools, described in Section 4, so they are not confident in the tools and not experienced enough to engineer a system they can trust.

---

## 8. Static Analysis Findings
{: .hl-tier-3}
{: .hl-tab-chain}

Two of the kit's files are described here by hash, both published by LevelBlue through AlienVault on December 16, 2026. Hashes for the operator's other files are withheld.

| File | What it is | SHA-256 |
|---|---|---|
| First-stage client | PowerShell script | `67efd79e09dd699ffadb84627ed4441425167b6427e4aa9b31e4250ffde7812d` |
| `hcs.exe` | .NET console tool that raises privilege | `838cb370182a70ef4e9d118224a400481eb12374643043ff0545a20704f5a078` |

LevelBlue's list calls `hcs.exe` "DCOMPotato", and a comment by the operator uses that name too. The better reading is a renamed build of the public PrintNotifyPotato technique (HIGH). It abuses the Windows PrinterNotify object, which is that technique's method. Its code was not compared with the public source.

<details markdown="1" class="hl-teardown"><summary>The rest of the kit, part by part</summary>

| Part | What it is | Built by |
|---|---|---|
| Second-stage script and its fallback | PowerShell that builds the module and installs the task | The operator |
| IIS module | C# source, compiled on the server | The operator |
| Database module | Small .NET library that reuses the application's database connection | The operator |
| Rebuilt PrintSpoofer | Native privilege tool with changed messages. The match rests on technique and options (HIGH), and the code was not compared with the public source | Public tool, rebuilt |
| `gp.exe` | GodPotato, a privilege tool | Public tool |
| chisel | Tunnel client. No change was seen in its packages and strings (HIGH), and it was not compared byte for byte with a release | Public tool |
| John the Ripper | Password cracker, with the same check and the same limit as chisel | Public tool |
| Exploit scripts | NemesIIS proof of concept with a swapped payload | Public code, changed |

Two choices in the kit matter to a defender. The module is compiled on the server from source, so its file hash can differ from one install to the next. The privilege tools are public ones under new names, so a search by file name alone will miss them.

</details>

---

## 9. MITRE ATT&CK Mapping
{: .hl-tier-2}
{: .hl-tab-chain}

The table holds 111 techniques and one boundary row. Of the techniques, 51 are OBSERVED and 60 are INFERRED, and the boundary row is NOT SHOWN. OBSERVED means output from a server or a run record shows the step, including an attempt that failed. INFERRED means the operator held code for the step or wrote about it, and no result is held. NOT SHOWN marks a boundary and claims no impact.

For an INFERRED row, the confidence says how surely the code does the step and not that it happened. Two techniques that rest on LOW evidence are left out. Technique names follow ATT&CK Enterprise v20.1.

<details markdown="1" class="hl-teardown"><summary>111 techniques and one boundary row, split by what is shown and what is only in scripts</summary>

| Tactic / Technique | Name | Status | Conf. | Evidence |
|---|---|---|---|---|
| Reconnaissance / T1589.002 | Email Addresses | INFERRED | MODERATE | SMTP probe scripts test candidate mailbox names |
| Reconnaissance / T1590.002 | DNS | OBSERVED | MODERATE | Subdomains enumerated, resolved addresses saved |
| Reconnaissance / T1590.005 | IP Addresses | INFERRED | MODERATE | List of provider-range addresses held |
| Reconnaissance / T1594 | Search Victim-Owned Websites | INFERRED | MODERATE | Scripts pull one organisation's public pages |
| Reconnaissance / T1595.001 | Scanning IP Blocks | OBSERVED | HIGH | Full port scans of outside hosts, outputs held |
| Reconnaissance / T1595.002 | Vulnerability Scanning | OBSERVED | HIGH | 338,167 targets probed, 2,798 returned the marker |
| Reconnaissance / T1595.003 | Wordlist Scanning | OBSERVED | HIGH | Payment-callback routes guessed with word lists, replies logged |
| Reconnaissance / T1596.005 | Scan Databases | INFERRED | HIGH | Collector pulls FOFA, Netlas and Shodan results |
| Resource Development / T1583.001 | Domains | INFERRED | MODERATE | Domains that imitate update services in the client scripts |
| Resource Development / T1583.003 | Virtual Private Server | INFERRED | MODERATE | Rented hosts used as tunnel endpoints in scripts |
| Resource Development / T1587.001 | Malware | INFERRED | HIGH | Own client, IIS module and database module held |
| Resource Development / T1587.004 | Exploits | INFERRED | MODERATE | PHP exploit labs, no success shown |
| Resource Development / T1588.002 | Tool | INFERRED | HIGH | chisel, John the Ripper, GodPotato, renamed privilege tools |
| Resource Development / T1588.005 | Exploits | INFERRED | HIGH | Public NemesIIS proof of concept, payload swapped |
| Resource Development / T1588.006 | Vulnerabilities | INFERRED | MODERATE | Exploit drivers name published CVE ids |
| Resource Development / T1588.007 | Artificial Intelligence | OBSERVED | HIGH | 20 Strix runs through a model gateway |
| Resource Development / T1608.001 | Upload Malware | OBSERVED | HIGH | Client modules staged on and fetched from operator hosts |
| Resource Development / T1608.002 | Upload Tool | INFERRED | HIGH | Public tools staged for download |
| Initial Access / T1190 | Exploit Public-Facing Application | OBSERVED | HIGH | CVE-2026-142748 at scale, 1,893 accepted the client requests |
| Persistence / T1053.005 | Scheduled Task | OBSERVED | HIGH | `OneDriveSyncCore` task on 663 of 667 surveyed servers |
| Execution / T1059.001 | PowerShell | OBSERVED | HIGH | PowerShell orders ran, results recorded per host |
| Execution / T1059.003 | Windows Command Shell | OBSERVED | HIGH | Shell output returned through `xp_cmdshell` on one server |
| Execution / T1677 | Poisoned Pipeline Execution | OBSERVED | MODERATE | Git post-checkout hook written and read back; firing not shown |
| Persistence / T1098.004 | SSH Authorized Keys | INFERRED | MODERATE | Script adds a key to the administrators authorized-keys file |
| Persistence / T1136.001 | Local Account | INFERRED | MODERATE | Script creates a hidden local administrator |
| Persistence / T1505.001 | SQL Stored Procedures | INFERRED | MODERATE | Script creates a procedure that restarts the client |
| Persistence / T1505.003 | Web Shell | OBSERVED | HIGH | Command runner in a web root, shown in host output |
| Persistence / T1505.004 | IIS Components | OBSERVED | HIGH | Server-wide IIS module, records on 44 servers |
| Persistence / T1543.003 | Windows Service | INFERRED | MODERATE | Script registers an OpenSSH service bound to loopback |
| Privilege Escalation / T1068 | Exploitation for Privilege Escalation | INFERRED | MODERATE | Script comment says the tool raises the web account to SYSTEM |
| Stealth / T1027.004 | Compile After Delivery | INFERRED | HIGH | IIS module compiled from source on the server |
| Stealth / T1027.010 | Command Obfuscation | INFERRED | HIGH | Commands wrapped as encoded PowerShell |
| Stealth / T1027.013 | Encrypted/Encoded File | OBSERVED | HIGH | .NET module sent AES-encrypted, reply encrypted too |
| Stealth / T1036 | Masquerading | INFERRED | MODERATE | Credential tool copied to a renamed executable |
| Stealth / T1036.004 | Masquerade Task or Service | OBSERVED | HIGH | Tasks named after OneDrive sync and Microsoft updates |
| Stealth / T1036.005 | Match Legitimate Resource Name or Location | INFERRED | HIGH | Folders and files carry Microsoft-like names |
| Stealth / T1070.004 | File Deletion | INFERRED | MODERATE | Scripts delete the operator's dumps and temporary files |
| Stealth / T1070.006 | Timestomp | INFERRED | HIGH | Handler dates set back, `web.config` write time restored |
| Stealth / T1078 | Valid Accounts | OBSERVED | HIGH | Recovered logins and keys tried, some accepted |
| Stealth / T1078.001 | Default Accounts | INFERRED | MODERATE | Scripts log in to SQL Server as `sa` |
| Stealth / T1078.004 | Cloud Accounts | OBSERVED | HIGH | Stolen cloud key and role credentials used on cloud APIs |
| Privilege Escalation / T1134.001 | Token Impersonation/Theft | INFERRED | MODERATE | Privilege tool impersonates a SYSTEM token |
| Privilege Escalation / T1134.002 | Create Process with Token | INFERRED | HIGH | Renamed tool starts a command with a SYSTEM token |
| Stealth / T1140 | Deobfuscate/Decode Files or Information | INFERRED | MODERATE | Exporter pushed in base64 and decoded with `certutil` |
| Stealth / T1218.011 | Rundll32 | INFERRED | HIGH | `rundll32` with `comsvcs.dll` for memory dumps |
| Stealth / T1564.002 | Hidden Users | INFERRED | MODERATE | Added account name ends in `$` |
| Stealth / T1564.003 | Hidden Window | INFERRED | HIGH | Persistence and tunnel commands start hidden |
| Stealth / T1620 | Reflective Code Loading | OBSERVED | HIGH | Database module loaded in a web worker's memory |
| Defense Impairment / T1112 | Modify Registry | INFERRED | MODERATE | Remote Desktop port set to 80 in the registry |
| Defense Impairment / T1685 | Disable or Modify Tools | INFERRED | MODERATE | Script adds a Defender exclusion for the tool folder |
| Credential Access / T1003 | OS Credential Dumping | INFERRED | HIGH | Scripts dump a web worker and scan for passwords |
| Credential Access / T1003.001 | LSASS Memory | INFERRED | HIGH | Fallback script dumps the LSASS process |
| Credential Access / T1003.002 | Security Account Manager | OBSERVED | HIGH | Copies of SAM, SECURITY and SYSTEM hives from one host |
| Credential Access / T1003.004 | LSA Secrets | INFERRED | MODERATE | Script reads the DPAPI_SYSTEM secret |
| Credential Access / T1110.001 | Password Guessing | OBSERVED | HIGH | Password and one-time-code guessing on one target, failed |
| Credential Access / T1110.002 | Password Cracking | OBSERVED | HIGH | John the Ripper cracked 6 of 15 bcrypt hashes |
| Credential Access / T1110.003 | Password Spraying | INFERRED | MODERATE | Spray scripts for mail accounts, no hit recorded |
| Credential Access / T1110.004 | Credential Stuffing | OBSERVED | HIGH | Harvested keys tried on outside services, some accepted |
| Credential Access / T1528 | Steal Application Access Token | INFERRED | MODERATE | Script searches for build-runner registration tokens |
| Credential Access / T1539 | Steal Web Session Cookie | OBSERVED | HIGH | Hosting-panel and site session tokens saved |
| Credential Access / T1552.001 | Credentials In Files | OBSERVED | HIGH | Web configuration files harvested across the fleet |
| Credential Access / T1552.004 | Private Keys | OBSERVED | HIGH | Private key store taken from one server |
| Credential Access / T1552.005 | Cloud Instance Metadata API | OBSERVED | HIGH | Temporary role credentials returned from metadata service |
| Credential Access / T1555 | Credentials from Password Stores | OBSERVED | HIGH | DPAPI blobs and master keys zipped and uploaded |
| Credential Access / T1555.003 | Credentials from Web Browsers | OBSERVED | HIGH | Chrome login store collected; it held no passwords |
| Credential Access / T1555.004 | Windows Credential Manager | OBSERVED | HIGH | Credential Manager entries listed on one host |
| Credential Access / T1606 | Forge Web Credentials | INFERRED | MODERATE | Script sends a forged token to a web API |
| Discovery / T1007 | System Service Discovery | INFERRED | MODERATE | Script lists services under named accounts |
| Discovery / T1012 | Query Registry | INFERRED | MODERATE | Survey reads uninstall and remote-client keys |
| Discovery / T1016 | System Network Configuration Discovery | INFERRED | MODERATE | Probe reads ARP entries and the gateway |
| Discovery / T1018 | Remote System Discovery | INFERRED | HIGH | Script pings and connects to internal hosts |
| Discovery / T1033 | System Owner/User Discovery | OBSERVED | HIGH | Commands returned the web application account |
| Discovery / T1046 | Network Service Discovery | OBSERVED | HIGH | Internal TCP sweeps found a few open services |
| Discovery / T1049 | System Network Connections Discovery | INFERRED | MODERATE | Script lists connections by process |
| Discovery / T1057 | Process Discovery | INFERRED | MODERATE | Script collects process lists with command lines |
| Discovery / T1069.001 | Local Groups | INFERRED | MODERATE | Script lists the local administrators group |
| Discovery / T1082 | System Information Discovery | OBSERVED | HIGH | Host names and web-server details surveyed |
| Discovery / T1083 | File and Directory Discovery | OBSERVED | HIGH | Web roots and directories listed |
| Discovery / T1087.001 | Local Account | INFERRED | MODERATE | Script lists local users |
| Discovery / T1087.004 | Cloud Account | INFERRED | HIGH | Script lists cloud users and roles with a stolen key |
| Discovery / T1518 | Software Discovery | OBSERVED | HIGH | Installed-software lists returned in the survey |
| Discovery / T1518.001 | Security Software Discovery | INFERRED | MODERATE | Script reads Defender exclusions and detections |
| Discovery / T1526 | Cloud Service Discovery | INFERRED | MODERATE | Scripts list cloud functions and notification services |
| Discovery / T1580 | Cloud Infrastructure Discovery | OBSERVED | HIGH | Cloud compute and databases listed with victim credentials |
| Discovery / T1619 | Cloud Storage Object Discovery | OBSERVED | HIGH | Cloud storage inventoried, with one object listing |
| Lateral Movement / T1021.001 | Remote Desktop Protocol | INFERRED | MODERATE | Tunnel built to reach Remote Desktop; no logon shown |
| Lateral Movement / T1210 | Exploitation of Remote Services | OBSERVED | HIGH | Internal IIS exploit attempt, only HTTP 400 returned |
| Lateral Movement / T1550.001 | Application Access Token | OBSERVED | MODERATE | Stolen mail-service API key accepted by the provider |
| Lateral Movement / T1550.002 | Pass the Hash | INFERRED | MODERATE | Pass-the-hash scripts held, result not shown |
| Lateral Movement / T1550.004 | Web Session Cookie | OBSERVED | HIGH | Saved panel session used to read a site file |
| Collection / T1005 | Data from Local System | OBSERVED | HIGH | Files and databases read and returned |
| Collection / T1074.001 | Local Data Staging | INFERRED | HIGH | Loot staged in temporary folders |
| Collection / T1114.002 | Remote Email Collection | OBSERVED | HIGH | Messages exported from one mailbox |
| Collection / T1119 | Automated Collection | OBSERVED | HIGH | One harvest template sent across 13,167 web roots |
| Collection / T1213.003 | Code Repositories | OBSERVED | HIGH | Source repositories cloned or archived, two organisations |
| Collection / T1213.006 | Databases | OBSERVED | HIGH | Databases queried, mostly counts, a few exports |
| Collection / T1530 | Data from Cloud Storage | INFERRED | MODERATE | Script samples files from cloud storage |
| Collection / T1560.001 | Archive via Utility | OBSERVED | HIGH | Credential files zipped before upload |
| Command and Control / T1071.001 | Web Protocols | OBSERVED | HIGH | Client and IIS module use HTTP and HTTPS |
| Command and Control / T1090.001 | Internal Proxy | OBSERVED | HIGH | chisel opened reverse SOCKS sessions to the operator |
| Command and Control / T1090.002 | External Proxy | INFERRED | HIGH | Residential proxies carry operator traffic |
| Command and Control / T1105 | Ingress Tool Transfer | OBSERVED | HIGH | Tools fetched by web request and `certutil` |
| Command and Control / T1132.001 | Standard Encoding | INFERRED | HIGH | Module carries base64 in custom HTTP headers |
| Command and Control / T1571 | Non-Standard Port | INFERRED | MODERATE | Remote Desktop on port 80 in scripts |
| Command and Control / T1572 | Protocol Tunneling | INFERRED | HIGH | plink and OpenSSH reverse tunnels in scripts |
| Command and Control / T1573.001 | Symmetric Cryptography | OBSERVED | HIGH | Loader replies decrypt with one fixed AES key |
| Exfiltration / T1030 | Data Transfer Size Limits | INFERRED | MODERATE | Receiver accepts chunked uploads |
| Exfiltration / T1041 | Exfiltration Over C2 Channel | OBSERVED | HIGH | Command output returned on the order channel |
| Exfiltration / T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | OBSERVED | HIGH | Loot posted over HTTP, one upload returned success |
| Impact / T1489 | Service Stop | INFERRED | MODERATE | Script stops all IIS sites and pools |
| Impact / T1565.001 | Stored Data Manipulation | INFERRED | HIGH | Scripts insert payout rows in one company's queue |
| Impact / T1657 | Financial Theft | NOT SHOWN | MODERATE | Very small transfer to the operator's wallet, source not shown |

</details>

Encryption for impact, data destruction, log clearing and phishing by this operator are not shown in the operator's files.

---

## 10. Infrastructure
{: .hl-tier-2}
{: .hl-tab-timeline}

The operator worked from one server it had full control of (HIGH), and used two families of web domains to deliver the client and its orders. No record shows who owns or rents that server.

| Asset | Role | Confidence |
|---|---|---|
| `microsoftupdateonline[.]com` and `sync[.]microsoftupdateonline[.]com` | First client host, used for enrolment, tools, orders and results | HIGH |
| `gupdateonline[.]com` | Second client family, also used to re-install the client | HIGH |
| A model gateway domain | Carried the AI-agent runs | Used by the operator HIGH, controlled by it MODERATE |
| Two tunnel hosts | Endpoints for tunnels from inside networks | Used by the operator HIGH, controlled by it MODERATE |
| A worker host | Named in the operator's files as part of a worker pool | Controlled by the operator MODERATE |

WithSecure published the first family on or before December 11, 2026, and Darktrace lists the same domain with a caveat that it may not be NemesIIS evidence. Huntress published the second on December 15. Both names imitate software-update services, which helps the traffic pass a quick look at a log.

"Used" is read directly from commands and run logs. "Controlled" stays at MODERATE because it rests on the operator's own files alone, and a provider's records would settle it.

The gateway, the tunnel hosts, the worker host and the operator's own server are withheld. A search for the published domains therefore covers the client traffic and says nothing about the tunnels.

Both client domains sit behind a shared content delivery network. Block the names and not the addresses, because the addresses serve other customers too. Whether any of the hosting is bulletproof is not shown, since no provider's abuse history was looked up.

---

## 11. Timeline
{: .hl-tier-2}
{: .hl-tab-timeline}

The earliest dated operator activity found is from November 27, 2026 (MODERATE), 11 days before the flaw used for the mass exploitation was patched. That early activity is tool set-up, AI-agent runs and one recorded order to the agents. No use of the flaw before its patch was found; the first probe found is December 9. Earlier activity is not excluded.

| Date (UTC) | Observation |
|---|---|
| November 27, 2026 | Tools installed on the operator's server, and the first AI-agent run starts |
| 2026-11-27 to 2026-12-03 | 20 AI-agent runs |
| November 29, 2026 | An agent's file records the person's rule of no phishing mail |
| November 30, 2026 | `microsoftupdateonline[.]com` registered |
| December 8, 2026 | Microsoft patches NemesIIS (CVE-2026-142748) |
| December 9, 2026 | First probe for NemesIIS by this operator |
| December 10, 2026 | By 01:31 UTC (log stamp), an agent's file records the person's order to pause and not run a prepared script |
| December 11, 2026 | `gupdateonline[.]com` registered. WithSecure had published the first client domain by this date |
| December 12, 2026 | Date of the roster that lists 771 servers enrolled outside the fleet |
| December 13, 2026 | Last probe in the scan records |
| December 15, 2026 | Last check-ins in the roster of the 695-server fleet. Huntress publishes the second domain and the task name |
| December 16, 2026 | Tunnels in use. LevelBlue's indicators for the client and `hcs.exe` appear through AlienVault |
| December 16, 2026 | An agent's file records the person's order to reopen one target and attack it fully, with money steps still held |
| December 17, 2026 | `sync[.]microsoftupdateonline[.]com` still in use |
| December 20, 2026 | Newest files, and the last check-in on record from any server |

---

## 12. Threat Actor Assessment
{: .hl-tier-2}
{: .hl-tab-attribution}

The actor is unknown, and the evidence is INSUFFICIENT to name a person or a group. The operator's identity, location and time zone are not shown either. Activity covers all 24 hours, which fits automation and says nothing about where anyone lives.

### A person gives orders, and it is not shown that it is one person

A person orders the AI agents (HIGH). Whether that is one person, a small crew or a customer on somebody else's agent platform cannot be told from the files (INSUFFICIENT). Five explanations were scored against nine pieces of evidence.

| Hypothesis | Inconsistencies | Where it stands |
|---|---|---|
| One person directs AI agents | 0 of 9 | Tied for the lead |
| A small crew shares one platform | 0 of 9 | Tied for the lead |
| A customer works on somebody else's agent platform | 0 of 9 | Tied for the lead |
| One person works mostly by hand | 3 of 9 | Fits least |
| The evidence is staged, or the structure is something else | Not tested | Not ruled out. No search for planted evidence was made |

The files speak of one "user", which looks like one person and does not prove it. An agent calls whoever is prompting it "the user", so a crew sharing a platform would leave the same trace. The files also name an operations role, worker machines and several access keys, which fit a crew at least as well.

My read is that one person with AI agents is most likely, because that is how people operate with these tools at the moment, and I have seen no reports of people renting out their setup to others. That rests on how these tools are being used generally, and the files here still do not decide it. Timing and other context could show whether it is one person or several working in shifts.

During this investigation the thought came to me that actors could be selling AI tools and whole environments to other threat actors, with the skills and workflows already set up. Think AI hack bots as a service. Criminals already sell AI tools on underground forums, [Google Threat Intelligence Group reported in November 2025](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools), and a complete, ready-to-use setup would be the next step. I have no proof that is what was happening here, and I do not think it was, but it is something to look out for in the future.

Almost all of this evidence comes from the operator's own files, and AI agents wrote much of it. That limits how far any of these calls can rise.

### Intrusions, not tests

The mass exploitation, the hands-on work and the preparation of the exploit request are intrusion at HIGH confidence. Target lists covered whole countries, commands ran on other parties' servers, and in the hands-on lane, the person ordering the agents asked which hosts were profitable.

The AI-agent runs against outside organisations, the hosting-panel takeovers and the payment work are intrusion at MODERATE. Section 4 gives the claim of authority made for some of the agent runs and what weighs against it.

### Language and motive

The person who gives the orders writes in Chinese (MODERATE). An agent could be translating, and language does not show nationality.

Money is a goal (HIGH). The person asked about profitable hosts, a payment monitor ran, and a written rule held payment steps for the user's order. Whether money is the main goal is less certain. The strongest alternative is that access and data are the goal, for later use or resale, because the harvest is far larger than the money shown moving. I think the operator very well could be an initial access broker, someone who sells access, and may also have got in faster than they could work out what to do with it.

The mundane part to me is that they had the access and tools for a much larger impact, did not as far as the files show, and were just collecting keys and access, although a few targeted exports did take customer records (Section 3). Maybe we caught them before the impact stage, which would be a good thing for the victims.

### What would disrupt this operator

I think the worst combination for this actor would be losing their AI service or wallet and then their web addresses, in that order, so they cannot just use the AI to set up a new hidden client. Finding the task name everywhere would hurt too, but that works against any actor using it.

### Link to other NemesIIS activity

On 42 servers, separate NemesIIS activity ran code and this operator's client delivery requests were accepted. Accepted does not mean enrolled, and no operator link was found (MODERATE).

| Call | What would change it |
|---|---|
| A person orders the agents | A record that the quoted orders were written by another program |
| One person, a crew or a customer | Account records from the gateway or panel, or separate login keys and working hours |
| The mass exploitation and hands-on work are intrusion | A dated authorisation from a target owner |
| No named actor | A qualifying overlap with a known group, or provider records |
| Money is a goal | Records of access being resold, or orders with another purpose |

---

## 13. Indicators of Compromise
{: .hl-tier-2}
{: .hl-tab-indicators}

The [indicator feed](/ioc-feeds/ai-directed-intrusion-operator-iocs.json) is short on purpose. It carries 7 operator-side indicator entries, and every one was published by another team first. They cover three domain names in two families, three hashes for two files and one scheduled task name.

| Indicator | What it is | Confidence | Action |
|---|---|---|---|
| `microsoftupdateonline[.]com` | First client domain, published by WithSecure, also listed by Darktrace and LevelBlue | HIGH | Block and search logs, with any name under it |
| `sync[.]microsoftupdateonline[.]com` | Host that enrolled clients and gave orders, published by WithSecure | HIGH | Block and search logs |
| `gupdateonline[.]com` | Second client domain, published by Huntress | HIGH | Block and search logs, with any name under it |
| `OneDriveSyncCore` | Scheduled task name, published by Huntress | HIGH | Investigate any hit |
| SHA-256 `67efd79e09dd699ffadb84627ed4441425167b6427e4aa9b31e4250ffde7812d` | First-stage client, published by LevelBlue through AlienVault | HIGH | Investigate any hit |
| SHA-256 `838cb370182a70ef4e9d118224a400481eb12374643043ff0545a20704f5a078`, and the MD5 `5246810324efdba1b90f95a9e888ce99` of the same file | `hcs.exe`, published by LevelBlue through AlienVault | HIGH | Investigate any hit |

Everything else is withheld for now. That covers four operator servers, the model gateway, the wallets, the IIS module's names and headers, access keys, and the hashes of the operator's other files. A clean search against this feed therefore does not clear a server, and the behaviour checks in Section 2 are the way to look for the rest. A clean search for `hcs.exe` also proves nothing, because as written the client deletes it after install.

---

## 14. Detection and Response Guidance
{: .hl-tier-2}
{: .hl-tab-indicators}

The [detection page](/hunting-detections/ai-directed-intrusion-operator-detections/) prints no rule. 50 draft rules exist, made up of 20 Sigma, 14 YARA and 16 Suricata. They rest on names, strings and hashes from the operator's own files, so they are withheld with those values. None is shown firing on live data (HIGH).

Until they can be printed, the page and Section 2 describe the behaviour in words. In order of value for a first pass, look for these four.

1. The task `OneDriveSyncCore`, because it was shown on 663 servers and takes one query to find.
2. The IIS worker process starting `cmd.exe` or PowerShell. As written, the module passes each order it receives to `cmd.exe`, and few sites need to do that.
3. A change to the server-wide IIS module list outside a planned change.
4. Requests to the two published domain families.

For a mature enough team, the first change I would make is automated response. A sign-in alert from an unusual country, as an example and not something found in this case, should ideally trigger AI-based triage, and on a high-confidence true positive, security orchestration, automation and response (SOAR) should reset that user's password, sessions and multi-factor authentication. If you can, an alert that malware executed on a host should trigger host isolation by endpoint detection and response (EDR). These actions need to run on their own, which takes knowing where they can happen without breaking things, plus visibility and tooling to do it well.

Three limits apply when a search comes back empty. HTTPS hides the client's traffic and the module's orders from a network sensor that cannot inspect decrypted traffic. IIS does not log custom headers by default. Most of the withheld network rules were only checked to load. A few were replayed against constructed requests, and none against campaign traffic, because none was available.

Some stolen files were posted over plain HTTP, so large outbound POST requests from a web server are worth a look.

Signs of the other intruders described in Section 5 are not covered here or on the detection page.

---

## 15. Confidence Summary and Evidence Gaps
{: .hl-tier-2}
{: .hl-tab-confidence}

What the operator built and what came back to it are well supported. Who the operator is, and who or what performed most of the work, are not.

| Claim | Confidence | What would change it |
|---|---|---|
| A very small transfer reached the operator's payout wallet and was moved on | DEFINITE | A fresh reading of the public ledger that disagrees |
| The IIS module, as written in its source, has no key | DEFINITE | A compiled copy from a server that differs |
| Other teams published the client, its domains, the task name and `hcs.exe` first | DEFINITE | Nothing expected, because the publications are dated |
| 688 of 695 fleet servers returned command output | HIGH | Evidence that the output is script text and not a server's |
| The task was on 663 of 667 surveyed fleet servers | HIGH | Current task lists from the servers |
| 338,167 targets probed, 2,798 returned the marker and 1,893 accepted the client requests | HIGH | Further result files, or a different recount |
| AI agents made 20 runs, 17 against five outside organisations | HIGH | A run record not seen here, or a target shown to be the operator's own |
| A person orders the AI agents | HIGH | A record that the orders were written by another program |
| The mass exploitation and the hands-on work are intrusion | HIGH | A dated authorisation from a target owner |
| Money is a goal | HIGH | Records of access being resold, or orders with another purpose |
| Credential stores, database rows and cloud credentials came back from selected servers | HIGH | A reading of the files that shows errors and not data |
| The agent runs against outside organisations are intrusion | MODERATE | A dated authorisation from a target owner |
| 1,552 entries count as separate systems in the operator's rosters and notes | MODERATE | Duplicates among the 95 per-victim records with no host id, or a ruling on the 312 entries left out |
| 771 more servers enrolled and 759 of them polled, in the roster of December 12 | MODERATE | The queue's server code, or signs that entries are sandboxes or forgeries |
| The `.sorry` encryption is another party's work | MODERATE | An encryptor or a matching account in this operator's files |
| The extra persistence belongs to a second intruder | MODERATE | The intruder's file or task definition, or operator code that names it |
| The person who gives orders writes in Chinese | MODERATE | Evidence that an agent translates from another language |
| No operator link to the separate NemesIIS activity | MODERATE | A file, key or account written by the operator in both cases |
| The very small transfer came from a withdrawal at a victim | LOW | Withdrawal records from the platform or its payment processor |

### Not shown

The evidence is INSUFFICIENT for each of these. They are listed so that nobody reads them into the findings above.

- That the operator is one person, or belongs to any named group.
- How many of the 1,893 servers that accepted the client requests went on to enrol.
- That the prepared request aimed at a payment callback was ever sent.
- That any of the hosting is bulletproof.
- That nobody has published the parts described below.

### What was already public, and what was not found

WithSecure, Darktrace, Huntress and LevelBlue had published the client, the domains, the task name and `hcs.exe`, and the use of AI penetration-testing tools against real companies was already public (Section 4).

I found no earlier publication of three things, namely how the client is given its orders, what the IIS module does, and one operator behind the AI agents, the NemesIIS fleet and the payment activity together. The search covered the web, 48 vendor pages, VirusTotal and urlscan on December 21 and 22, 2026. OTX beyond the one LevelBlue list, ThreatFox, URLhaus and the Hunt.io API were not queried, and paid reporting was not seen. Chinese-language searches ran on an index limited to the United States, and other languages were not covered in full.

### What is missing

- A victim's or provider's own logs. They would confirm or lower every grade in Section 5.
- Session records that name an author, which would separate the agents' work from a person's in the largest part of the campaign.
- A search for planted evidence in the operator's files.
- The server code of the order queue, which would show which enrolled entries are real servers.
- File times from one of the encrypted servers, which would settle whether that party came before or after this operator.

### The source base

Almost everything here rests on the operator's own files, which show what was run and recorded. That is also the weakest point. If those records are not honest, every victim grade falls until a victim or another outside source confirms it.

The background on the flaw and on the earlier publications rests on vendor pages. LevelBlue's findings were read through the AlienVault list, and its original post was not read. I read a part of the files in full; files carrying victim data were handled as a class and not read in full.

---

## 16. References
{: .hl-tier-2}
{: .hl-tab-confidence}

### Earlier publications of this operator's indicators

- WithSecure (on or before December 11, 2026): [NemesIIS](https://www.withsecure.com/en/resources-hub/w-labs/nemesiis/). First publication found of the `microsoftupdateonline[.]com` family.
- Darktrace (December 10, 2026, updated December 15): [NemesIIS exploitation and defensive priorities](https://www.darktrace.com/blog/nemesiis-cve-2026-142748-exploitation-investigation-and-defensive-priorities). Lists the same domain, with a caveat.
- Huntress (December 15, 2026): [Exploitation of NemesIIS](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet). First publication found of `gupdateonline[.]com` and the name `OneDriveSyncCore`.
- LevelBlue SpiderLabs, through AlienVault (December 16, 2026). Hashes of the client and of `hcs.exe`, and the first client domain.

### AI agents used in intrusions

- Google Threat Intelligence Group (November 5, 2025): [GTIG AI Threat Tracker: Advances in Threat Actor Usage of AI Tools](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools).
- SOCRadar (November 30, 2026): [AI agents and payment processors](https://socradar.io/blog/ai-agents-compromised-payment-processors-737793-cards/).
- Hunt.io (December 16, 2026): [Hunting AI offensive frameworks](https://hunt.io/blog/hunting-ai-offensive-frameworks).

### The flaws and the other party's ransomware

- CISA (October 21, 2026): [Critical vulnerabilities in PHP](https://www.cisa.gov/news-events/alerts/2026/10/21/critical-vulnerabilities-php-require-immediate-patching).
- Unit 42 (December 2026): [NemesIIS CVE-2026-142748](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/). The ransomware family deployed through the same flaw.
- Sophos (December 2026): [NemesIIS leads to multiple strains of ransomware](https://www.sophos.com/en-us/blog/nemesiis-leads-to-multiple-strains-of-ransomware).

### Framework

- [MITRE ATT&CK Enterprise](https://attack.mitre.org/).

---

© 2026 Joseph, The Hunters Ledger. Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), free to republish and adapt, including commercially, with attribution to The Hunters Ledger and a link to the original.
