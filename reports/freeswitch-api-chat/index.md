---
title: "Mass Exploitation of the FreeSWITCH API Chat Flaw: Data Taken From Hundreds of Phone Servers"
date: '2026-12-25'
layout: post
permalink: /reports/freeswitch-api-chat/
hide: true
unlisted: true
sitemap: false
preview_cover_label: FreeSWITCH
preview_severity: critical
category: "Cybercrime"
description: "One operation took data from hundreds of phone server addresses. A known, fixed FreeSWITCH flaw is the way in I can show on at least 169 of them. What owners should close, what to look for, and what to change after a break-in."
detection_page: /hunting-detections/freeswitch-api-chat-detections/
ioc_feed: /ioc-feeds/freeswitch-api-chat-iocs.json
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
  - "192[.]210[.]214[.]175"
  - "205[.]234[.]152[.]230"
  - "a6f2e15434d9eb722efe87a082c01809364ae58bc343956992c3217ea03b6592"
  - "1dcfa6648f6c5fbab6902232e9e0db4d4cc8c7b676172f7322e0b9ca4a1a63ec"
figure_nav:
  - image: freeswitch-api-chat-attack-path.svg
    parts:
      - label: "The fixes, and what is not a fix"
        anchor: "#close-it"
      - label: "How they got in"
        anchor: "#how-they-got-in"
      - label: "The flaw in the lab"
        anchor: "#6-dynamic-analysis-what-the-flaw-does-in-the-lab"
      - label: "What was taken"
        anchor: "#what-was-taken"
      - label: "If a command ran"
        anchor: "#if-a-command-ran"
---

**Campaign Identifier:** FreeSWITCH-API-Chat-Mass-Exploitation-192[.]210[.]214[.]175<br>
**Last Updated:** December 25, 2026<br>
**Threat Level:** CRITICAL

> **Risk vs. Campaign Threat Level.** CRITICAL rates the campaign: the flaw runs commands, [CISA lists it as exploited](#17-references), and data came back from hundreds of phone server addresses. The 5.2/10 in Section 5 rates only what the script set does to one server, where it takes data and leaves little behind.

---

## 1. Executive Summary
{: .hl-tier-1}
{: .hl-tab-overview}

One operation got data out of hundreds of phone server addresses. The way in I can show is one kind of text message, which uses a FreeSWITCH flaw that was already public and already fixed. It is shown on at least 169 of the 886 addresses on my notice list, and for 690 I cannot show how they were entered.

Many of the tools were half-working and much of the code was likely written with an AI assistant (MODERATE). It worked anyway. Files, databases or configuration came back from 528 phone server addresses, and that count is a floor on what the files show. If you run FreeSWITCH and have not moved to version 1.11.3 or turned chat off, a login requirement does not protect you.

- The way in I can show is CVE-2026-116779, a flaw that lets a text message to the server run commands on it. The maker published its advisory on October 28, 2026, and data was coming back to this operation within weeks.
- Phone logins, carrier logins and whole configurations were taken. In the largest loss I found, 703,886 German phone number records left through one server, which I infer at HIGH.
- The operator also tried to stop phone servers. 516 phone service endpoints, each an address with a port, accepted a stop message. The form that was sent is inferred, and the best reading of the messages is a test (MODERATE). No server is shown to have stopped, but the attempt says something about how much harm this operator would accept.
- Money from other people's phone service is the best fit for the motive, at MODERATE. Outbound calls were started from one server, and none is shown to have been answered or billed.
- Who did this is unknown. Three attack servers belong to one operation (HIGH), and nothing I hold supports a name, a group or a country.
- For owners, the work is to close the flaw, look for a shell started by FreeSWITCH, and change every password in the phone configuration if a command ran.

What stands out to me is how ordinary this was. In my view, an actor who is either unskilled or leaning on AI had tools that did not work, and still did damage with known vulnerabilities. The next section is for the person who owns the phone server.

---

## 2. What Owners Should Close, Look For and Change
{: .hl-tier-1}
{: .hl-tab-overview}

You are exposed if your FreeSWITCH is older than 1.11.3 and takes chat messages from the internet. FreeSWITCH is often inside another phone product, so check what your phone system is built on. I tested stock 1.11.2 and 1.11.3 only. I did not test older versions or packaged products, so ask your supplier which version you have.

### Close it

1. Upgrade to FreeSWITCH 1.11.3, which refuses the message.
2. If you cannot upgrade yet, set `enable-chat` to false on every SIP profile, then reload the profile as your version's manual says. The [maker's advisory](https://github.com/signalwire/freeswitch/security/advisories/GHSA-mg63-h38w-8p9p) says the stock setup leaves chat on for both the internal and the external profile. The setting also stops all incoming SIP text chat on that profile. In my lab it stopped the command on 1.11.2.
3. On 1.11.3, leave `enable-chat-api-proto` off. Turning it on brings the old behaviour back.
4. Remove every directory user that has neither a password nor a stored password hash (`a1-hash`). The advisory says the stock sample configuration ships two, a user named `default` and a Skinny phone example, and that such a user can log in.
5. Take the event socket and the XML-RPC service off the internet, and change their shipped passwords. These are two remote-control doors into the same server, and this operation tried both.

Some things look like a fix and are not. Requiring a login is not protection. Any one working account is enough to run the command, so strong passwords of your own do not settle it. The maker's advisory says that the inbound address list and the `disable_system_api_commands` setting do not close it either. A 202 reply does not test the fix, because the server also sends 202 when chat is off and nothing runs.

### Look for it

- Search the FreeSWITCH log, usually named `freeswitch.log`, for `Chat proto [api]`. On 1.11.2 that error line carries the command that ran. On 1.11.3 search for `'api' chat proto`, which marks a refused attempt.
- Look for a shell, a network tool or a database client started by the `freeswitch` process.
- Do not stop at a clean process list. The advisory says the same message can also reach inline Lua and other FreeSWITCH commands. These need not start any program, so no shell does not mean no break-in.
- Look in firewall logs for the two addresses in the Indicators section, in both directions. Finding neither address does not clear you, because the operation also used a server I do not list.
- Compare gateways and administrator accounts with a copy you trust. One script held by the operator would add a gateway, though I cannot show that it ran.
- Ask your carrier for call records and look for calls nobody made.

An empty log clears nobody. Some requests leave no line, and an accepted event-socket login leaves none in the FreeSWITCH log.

If you run a FreeSWITCH server on a public address, you can ask me whether that address is on my notice list. Write to [intel@the-hunters-ledger.com](mailto:intel@the-hunters-ledger.com) from a mailbox at the organisation that runs the server, and include the address. Before I answer I will ask for proof that does not come from the server itself, such as a reply from the contact listed for the address in the public registry, and I will not discuss anyone else's server.

An address that is missing from the list is not cleared. The list holds only addresses where the operator's files show content or command output coming back, so it leaves out servers where only a login or a message was accepted.

### If a command ran

First take the server off the network and image it, then close the flaw, then change passwords. This stops your phones. If you cannot do this yourself, call your phone supplier or an incident responder before changing anything.

Treat every password in the phone configuration as taken. That covers extensions, carrier gateways, the database and the event socket. Tell your carrier at the same time, because a stolen gateway login can be used from somewhere else after your server is clean. I found no added user, no scheduled job and no hidden way back in the operator's scripts, but commands typed by hand would leave no script behind.

---

## 3. Victims: Who Was Hit, and How Far the Operator Got
{: .hl-tier-2}
{: .hl-tab-victims}

Content came back from 528 phone server addresses. Those are up to 472 machines, which is an upper bound, because one machine can have several addresses. Another 366 addresses returned command output only, which shows that a command ran and does not show that data was taken. These are separate groups and I do not add them together.

Every count here is a floor on what the files show, not on real victims. Part of the operator's files was read whole, most were read only by a script, and part of the oldest material is missing.

I hold the returned content at HIGH. A second reader judged a sample without seeing my result, and compared the address and the kind of thing that came back. The address was right on all 178 servers. The kind was wrong on 2, which I had counted as returned content and have since taken out.

### The grades

The grades rate the proof and not the damage. ACCESS SHOWN is the strongest, because a file or command output came back after a command the operator sent. COMPROMISED is one step lower. Data came back or a login was accepted, but the record does not show a command running.

REACHED means the server took a message, answered a scan, or only stood in a scan's result log. LISTED means it was on a target list. I name no victim, and no owner is confirmed for any server.

| Victim | Grade | What the operator's files show | Latest dated evidence |
|---|---|---|---|
| 438 phone server addresses | ACCESS SHOWN | Content returned (graded in groups, MODERATE) | Not dated per server |
| 27 phone server addresses | COMPROMISED | Content returned. Seven through a default XML-RPC login (HIGH), the other 20 with no sign of how it left (LOW) | Not dated per server |
| 365 phone server addresses | ACCESS SHOWN | Command output only (MODERATE) | Not dated per server |
| 58 phone server addresses | COMPROMISED | A login was accepted and nothing is shown taken (MODERATE) | Not dated per server |
| About 397 phone server addresses | REACHED | Accepted a stop message with a 202 reply (HIGH). Counted from address and port pairs, less those in a higher row | No later than December 19, 2026 |

The rows are not dated address by address. Search from November 11, 2026, and earlier if your logs allow.

Separately, 655,113 addresses stood in the operator's scan results, with no access shown (REACHED, MODERATE). They are not counted as victims. Some of them may also be counted in a row above, because I did not compare the two sets again.

For 284 of the addresses graded ACCESS SHOWN, the proof is one returned user-name line. The table also leaves out two groups. One is 231 addresses that only accepted a message (REACHED, HIGH), and the other is 15 known only from the operator's own table (COMPROMISED, LOW).

I graded 86 more servers one by one, and they came out as 61 ACCESS SHOWN, 4 COMPROMISED, 11 REACHED and 10 LISTED. Of the 528 addresses with content, 438 and 27 are in the table and 63 are among the 86. Of the other 23, one returned command output only, one accepted a login, and 21 show nothing returned. No second reader has tested the grades.

### What was taken

The passwords matter most, because they work until someone changes them. Over the first 491 of the 528 addresses, at least 47,000 phone logins with a password came back, from more than 200 addresses. One server accounts for 24,193 of them. At least 2,000 carrier gateway logins with a password came back as well, from about 300 addresses. I hold these two floors at MODERATE.

A gateway entry is not always a credential. On one server, 193 of 196 entries have a blank password, and I have left entries like that out of the count.

The account file, which lists a server's users, came from 41 of the 43 servers in the first set I counted. Password hashes came from three.

### The largest loss

The biggest single loss is a table of 703,886 German phone number records. It left through one server, which I infer at HIGH. The operator's listener logged one receipt whose size equals that table after compression and encoding, and the operator's own summary names the same server as the source.

The table holds no name, street address or call record. One account holds a large share of the numbers, and those are probably stock that was not yet assigned. So these are number records, and calling them customers would be wrong. The owner of the server is not confirmed. I also cannot tell whether the table came from the server itself or from a system behind it.

### How they got in

My notice list holds 886 addresses, 524 with content returned and 362 with command output only. Four of the 528 and four of the 366 are not on it, because they carried a sign of being a decoy.

The flaw is shown on at least 169 of the 886, at HIGH. On 149 of them a reply and its output stand in one record. On 20 more, bytes came back on the very port that the flaw's request had named. It is likely on another 18 (MODERATE).

An XML-RPC login accounts for 8 and a FreePBX flaw for 1. For the other 690 my tests did not show the way in. The 169 are a share of the cases that can be told, and they are not an estimate for the rest.

### Decoys in the count

Some of these servers are likely honeypots, which are fake systems set up to be attacked. Five web hosts among the targets are decoys (HIGH). Ten of the first 43 phone servers share a row or a password with an unrelated network, and the same test flags 47, 3 and 6 addresses in three later groups. A product default would look the same as a copied decoy, so I cannot separate them. The content did come back. I do not claim a real victim behind each address.

### Who was told

The notice list holds 886 addresses in 60 countries, at most 835 machines. On December 25, 2026, I sent notices to CERT.br and CERT-Bund with their rows encrypted, and to CISA and the Canadian Centre for Cyber Security with counts only. For the 260 addresses in 56 other countries I asked Shadowserver, through its web form, whether it takes such a list. All I have from Shadowserver is an automatic receipt.

I do not publish the list. If your server is in Brazil or Germany, you can also ask your national CERT, which holds the rows. Section 2 says how any owner can ask me.

---

## 4. The Shutdown Attempts
{: .hl-tier-2}
{: .hl-tab-chain}

516 address and port pairs accepted a stop message from this operator. A stop message asks FreeSWITCH to end its own process, which on a working phone server would cut service. Accepted means the server answered 202, and that is all it means. No server is shown to have stopped.

I think the fact that this actor tried to shut down that many systems is telling on its own. That is my view and I mark it as mine. The rest of this section is what the files and the lab can carry.

### What was sent, and how that is known

The operator's logs hold the replies and not the requests. So the exact message that went to the 516 is not on record. A script held by the operator writes the stop message in a doubled form, which names the command interface twice. The logs match that script's output format, and one log of 208 also matches by file name. From that I infer that the doubled form was sent. An earlier version of the script with another form cannot be excluded.

The messages carry no date. The script and its output existed by December 19, 2026. Three of the replies carry wording that does not look like FreeSWITCH, so those three may have come from something else (inferred).

### What the lab shows

I sent both forms to my own stock builds. The doubled form stopped nothing on 1.11.2 or 1.11.3, although 1.11.2 answered 202 to it. The single form stopped 1.11.2 every time, and 1.11.3 refused it. With a supervisor, a program that restarts a stopped service, the server came back after each stop. Without one it stayed down. A supervisor that restarts only after a failure would likely leave it down too (inferred, not tested).

| Form of the stop message | FreeSWITCH 1.11.2 | FreeSWITCH 1.11.3 |
|---|---|---|
| Doubled, as in the operator's script | Answers 202, keeps running | Refuses with 403, keeps running |
| Single, held in another of the operator's scripts | Answers 202, then the process ends | Refuses with 403, keeps running |

A note on the figures from my lab. Message authentication was switched off in it. A stock server challenges the sender first, and a valid login does not stop the flaw on 1.11.2, which was already public ([issue 3078](https://github.com/signalwire/freeswitch/issues/3078)). Distributor packages were not tested.

{% include video-figure.html slug="freeswitch-api-chat" src="f03-shutdown-clip.mp4" poster="f03-shutdown-poster.png" width="1280" height="720" n="1" seconds="15" caption="The doubled form stops nothing on my 1.11.2 build, and the single form stops it. Message authentication, on in a stock server, was off. Drawn from captured lab output, not filmed, with pauses added by my test script." text="A lab FreeSWITCH 1.11.2 with no supervisor answers 200, gets a shutdown request in the doubled form from the operator's script, replies 202 and keeps running. The same request in the single form also gets 202, and then the server process exits with code 0. On screen it says that 516 address and port pairs accepted a stop message and that the form they were sent was not observed." %}

The operator held the form that works as well as the one that does not. I found no output from the script with the working form, so I cannot say it was used. The operator's own tool marked 7 servers as down after the message. That mark counts any failed connection, a firewall block included, so it does not prove a stop. Whether the operator knew that the doubled form does nothing on a stock server cannot be told.

### Two readings

The first reading is that the operator was willing to cause an outage. That much can be shown. Someone who sends a stop message to phone servers accepts that some of them may go dark, along with the people who depend on them. None of the scripts of this kind starts the service again afterwards.

The second reading is that the stop served as a test. The scripts check whether the server's port drops after the message. If it drops, the operator knows that the command ran. This is the best reading of the messages themselves, at MODERATE, and it fits an operator who was trying to find out which servers would obey. In my lab the doubled form stops nothing on a stock 1.11.2, so on a stock server this test could never have said yes.

Both can be true at once, because a test that takes down a phone server still takes it down. My own reading goes further than the evidence does. The stop messages show the motivation of this actor, I think, and it was not just about money or stealing data.

The evidence supports less than that. Disruption as the goal stands at LOW, and the files do not exclude it as part of the motive. The stop scripts stand in the December folder. I found none in the scripts and command files searched from the rest of the operation, although commands were running on hundreds of phone servers. That search was by pattern, so a command put together from parts would be missed.

An owner's outage record with a time on it would move this. So would a wide send of the working form.

---

## 5. Technical Classification: A Script Set Built Around One Flaw
{: .hl-tier-2}
{: .hl-tab-chain}

This script set can run commands on a FreeSWITCH phone server, copy its files and databases out, guess passwords on several kinds of phone system, and ask a server to place calls. It is a collection of Python, shell and PHP scripts and not a malware family (HIGH). I found no compiled program among the file types checked in the later sets.

The main flaw is CVE-2026-116779. FreeSWITCH accepts text messages over SIP, the protocol that sets up internet phone calls. When the recipient of such a message begins with `api+`, an unfixed server passes the rest to its own command interface. That is like a mail room that opens a letter addressed to "the boss" and carries out what it says without asking who sent it.

<figure style="text-align: center; margin: 2em 0;">
  <img loading="lazy" width="1000" height="1010" src="{{ "/assets/images/freeswitch-api-chat/freeswitch-api-chat-attack-path.svg" | relative_url }}" alt="Left to right diagram of five steps, with four boxes below. Step 1, internet scan: the operator swept large address lists for phone services and logged who answered. Step 2, one chat message: a SIP text message to the phone server, addressed to api+. Step 3, the server runs a command: an unfixed FreeSWITCH starts a shell, and for most servers the way in is not shown. Step 4, data goes back: files, configuration and logins go to the operator from at least 528 phone server addresses. Step 5, drawn with a dashed border, what the logins open: phone service and the carrier account, with no use of a taken login elsewhere shown. A green cut mark sits between steps 2 and 3. Its box says to upgrade to FreeSWITCH 1.11.3 and keep enable-chat-api-proto off, or set enable-chat to false. A red box says requiring a login does not cut the path, because any one working account is enough. A grey box says to close the event socket and XML-RPC as a separate door, which does not stop the chat message. A last grey box says that after a command ran, change every password in the phone configuration and tell the carrier.">
  <figcaption><em>Figure 2: The chat message path from scan to lost data. The upgrade or turning chat off cuts it before a command runs, a login requirement does not, and passwords already taken still have to be changed.</em></figcaption>
</figure>

| Stage | What the operator did | Where it is shown |
|---|---|---|
| 1. Scan | Swept large address lists for phone services and logged who answered | Result logs on the attack servers |
| 2. Get in | Sent messages addressed to `api+`, and tried shipped passwords on other services | Replies and returned output |
| 3. Run commands | Had FreeSWITCH start a shell on the server | Command output from the servers |
| 4. Collect | Read configuration, account files and phone databases | Returned files |
| 5. Send out | Had servers send the data back unencrypted, often base64-encoded | Listener records |
| 6. Use the access | Started outbound calls from one server | Call replies and one server log |
| 7. Try to stop servers | Sent stop messages that 516 address and port pairs accepted | 202 replies, with no stop shown |

### Risk score

My overall risk score is 5.2/10, a weighted mean of six ratings of what this script set does to one server. The ratings are my own judgment. The score is high on taking data and low on staying in.

| Dimension | Weight | Score (X/10) | Why |
|---|---|---|---|
| Data exfiltration | 20% | 9 | Whole configurations, databases and logins came back in bulk |
| System compromise | 20% | 8 | Commands ran on the server through the flaw |
| Persistence | 15% | 2 | None found in the scripts searched |
| Evasion | 15% | 2 | Data left unencrypted, with no log removal found |
| Lateral movement | 15% | 3 | Stolen logins could reach other systems, and no such move is shown |
| Detection challenge | 15% | 5 | Some messages leave no log entry, and accepted event-socket logins leave none |

The CRITICAL level at the top rates the campaign and not the scripts.

### AI help, and tools that did not work

Much of the code was likely written with an AI assistant (MODERATE). One message among the files reads like a reply in a running conversation, pasted blocks broke up in a shell, and many scripts are near-identical rewrites. No file names an assistant.

Most of the tools that I can show ran nothing are in the December files, and one such sender also stands elsewhere in the operation. In the December files, 13 of 25 larger senders and 9 of 18 short ones are not established as meeting the flaw. In the later sets I examined, 75 of 133 new shell scripts send a form that works, and 68 get the output back as written. That comes from reading the scripts.

My own view is that this actor is not super skilled and is not doing anything crazy. That is a judgment and not a finding, because the files show errors in some places and working code in others. The part that is a big deal to me is the AI side. An actor who is unskilled, or relying on AI totally without being skilled at using it, still got impact.

---

## 6. Dynamic Analysis: What the Flaw Does in the Lab
{: .hl-tier-2}
{: .hl-tab-chain}

One message is enough to run a command on FreeSWITCH 1.11.2, and 1.11.3 refuses the same message. I ran both versions as stock source builds on an isolated network and sent both the same kinds of message. I think this is the most useful part for defenders, because it shows what actually happens and makes for better detections.

| Test | FreeSWITCH 1.11.2 | FreeSWITCH 1.11.3 |
|---|---|---|
| Command sent percent-encoded | Ran | Refused with 403 |
| Command joined with plus signs, or doubled | Answered 202, nothing ran | Refused with 403 |
| Correct login, then the message | Ran, 12 of 12 times | Refused with 403, 12 of 12 times |
| `enable-chat` set to false | Answered 202, nothing ran | Stays closed |

{% include video-figure.html slug="freeswitch-api-chat" src="f01-versions-clip.mp4" poster="f01-versions-poster.png" width="1280" height="720" n="3" seconds="12" caption="One percent-encoded message runs a harmless command on FreeSWITCH 1.11.2 and is refused by 1.11.3. Message authentication, on in a stock server, was off on both. Drawn from captured lab output, not filmed, with pauses added by my test script." text="FreeSWITCH 1.11.2 gets a percent-encoded message carrying a harmless test, replies 202, and the command's test file is found on the server. The same message then goes to 1.11.3, which replies 403, and no test file is found." %}

The second row explains a good part of the tools that did not work. Some of the operator's senders used a form that works, and some used a form that ran nothing.

### Why a login is not the answer

A stock server asks for a login before it takes a message. The recorded demonstrations were made with that check switched off, and a stock server challenges the sender before anything else. With a correct login the command ran every time, so the check only narrows who can use the flaw. This was public before I tested it, on the FreeSWITCH issue tracker in July and in the maker's advisory in October.

It also says something about the servers that were hit. Those that returned data through this flaw must have taken the message without a login, which I infer, because most of the operator's senders cannot answer the challenge. Why those servers were set that way cannot be told. I found no sign that the operator answered a login challenge.

### What the server logs

On 1.11.2 the command appears in an error entry that names `Chat proto [api]`. Some messages leave no log entry, so a missing entry proves nothing. On 1.11.3 a refusal is written as a warning that names the `'api' chat proto`.

<figure style="text-align: center; margin: 2em 0;">
  <img loading="lazy" width="1280" height="720" src="{{ "/assets/images/freeswitch-api-chat/f02-logs.png" | relative_url }}" alt="Drawn panel of server log lines from the lab with command and sender left out: an ERR entry naming Chat proto api on 1.11.2, and a WARNING rejecting the message on 1.11.3. Message authentication was off in the lab.">
  <figcaption><em>Figure 4: What each build logged for that message: an error entry on 1.11.2, a rejection warning on 1.11.3. Message authentication, on in a stock server, was off. Some messages leave no log entry, so a missing entry proves nothing. The 1.11.3 line is shortened. Times are UTC. Drawn from the server logs, not a screenshot.</em></figcaption>
</figure>

With chat switched off, 1.11.2 still answers 202 and runs nothing. That is why a 202 tells you nothing in either direction.

{% include video-figure.html slug="freeswitch-api-chat" src="f04-chat-off-clip.mp4" poster="f04-chat-off-poster.png" width="1280" height="720" n="5" seconds="9" caption="With enable-chat set to false, my 1.11.2 build accepts the message but runs nothing, so a 202 reply does not show that anything ran. Message authentication, on in a stock server, was off. Drawn from captured lab output, not filmed, with pauses added by my test script." text="A lab FreeSWITCH 1.11.2 with enable-chat set to false gets a percent-encoded message with a harmless test and replies 202, accepted. No test file appears on the server, so nothing ran." %}

Encrypted SIP, versions before 1.11.2 and packaged products were not tested.

---

## 7. Technical Capabilities Deep-Dive
{: .hl-tier-3}
{: .hl-tab-chain}

The FreeSWITCH senders and the database scripts did most of the damage. The rest of the set reaches for other phone products and got little that I can show. Each block below stands on its own.

### Collecting the phone configuration

The collection scripts go straight for what lets someone make calls. They read the phone system's database settings, log in with them, and pull gateways, extensions and devices.

<details markdown="1" class="hl-teardown"><summary>How the collection scripts work, and the traces they leave</summary>

The script `a.sh` runs `psql` or `mysql` against the phone system's own database. It writes a small PHP helper, `q.php`, to `/dev/shm` or `/tmp`. One victim server's error output names `/dev/shm/q.php`, so I infer the helper was written at least once. Four variants of `a.sh` are part of what ties the operation together (HIGH).

A second script, `s2.sh`, packs the configuration into `/tmp/l.tgz`, cuts it into parts under `/tmp/p.*` and uploads them to the operator. No run of it is shown.

Data went back in two ways. Some servers sent it as raw UDP or TCP to a listener on a random high port. Others placed it, base64-encoded, in the path of a web request. Longer results came in numbered parts. Neither route is encrypted, so a network capture would show the content.

</details>

### Guessing passwords

The guessing tools do not use the flaw at all, so fixing FreeSWITCH does not stop them. The one to look for calls itself `fsauto/3` in its requests.

<details markdown="1" class="hl-teardown"><summary>Password guessing against four kinds of service</summary>

`esa.py` tries event-socket passwords and then XML-RPC logins, and `sipx.py` is a second guessing tool. Other scripts take on SIP phone accounts and web logins.

On one server the operator's tool marked 248 of 249 phone account names as verified. That is the tool's word (MODERATE), and a decoy would look the same. One default web login was accepted, again by the tool's own test (MODERATE). A separate company's site refused or limited all 640 logged tries (HIGH).

Event-socket logins were accepted on some servers and nothing is shown taken. Most of those answers came from likely decoys, and I do not count them. The other 55 are counted, among the 58 login-only addresses in Section 3.

</details>

### Starting calls

Outbound calls were started from one server. The operator also held a dialler built for long paid calls, which I cannot show was run.

<details markdown="1" class="hl-teardown"><summary>The calls, the dialler and the hang-up</summary>

One call on December 16, 2026 is shown by both the returned call id and the server's own log. It went to a carrier gateway, meaning one that the server itself was configured to use. I did not look up who owns that gateway. The call ended on a carrier error, 503, and was not answered.

Seven success replies with a call id are held in all. The outcome of the other six cannot be told, and I infer that they were calls from the same server (MODERATE). Which server it was is inferred too, from the folder and from the called address, which is one of its three configured gateways. Nine more call requests went to five other servers and were accepted, and at most four of them named an active gateway. None of the calls is shown answered or billed.

The dialler `k.sh` is written to keep 30 calls up to three foreign numbers, end each one 1,800 seconds after answer, and redial. Long parallel calls suit paid numbers better than they suit a test. Who would be paid for those numbers cannot be told. A mass call tester, `fsdial.py`, was started against 427,890 targets, and the record I have from it shows no call command.

On the same day, one server reported success to a command that hangs up every call. The command itself is not held, and that calls were cut stands at LOW. If it worked, customers' calls went with it.

The success reply is dated only by when it was fetched, and when the hang-up itself ran is not shown. A log that counts towards 50 starts 34 seconds after that fetch and reaches 43 at most. One possible reading is that the lines were cleared before a bulk call run (LOW). The 43 is not a count of calls placed or answered.

</details>

### Reaching for other phone products

The operator also went after FreePBX, Issabel, ASTPP and two FreeSWITCH remote services. The results were small. A default XML-RPC login gave up configuration on at most 9 systems, and FreePBX gave command output from one server.

<details markdown="1" class="hl-teardown"><summary>What was tried on each product, and what came of it</summary>

| Route | Flaw or weakness | What came of it | Confidence |
|---|---|---|---|
| XML-RPC | Known default login | Configuration returned from 43 addresses, at most 9 systems | HIGH |
| Event socket | Shipped password, CVE-2019-19492 | Logins accepted, nothing shown taken | MODERATE |
| FreePBX user panel socket | CVE-2026-73665 | Command output from one server | HIGH |
| FreePBX template login | CVE-2026-46376 | No login accepted | HIGH |
| Issabel | CVE-2026-89026, a forged access token | No server is shown to have run the command | HIGH |
| ASTPP | A script that would overwrite the first admin password | No sign that it ran | HIGH |
| Exposed web settings files | Files left readable | Read from five web hosts, most likely decoys. Five database logins refused | HIGH that the keys are not genuine (inferred) |

The 43 XML-RPC addresses are not 43 victims. 35 of them share one configuration and sit in one small network block, so they are one system or a decoy, and I leave them out of the 528. The other 8 are counted, seven in one row of the table in Section 3 and one among the servers I graded one by one.

The two Issabel scripts carry a third party's banner, so not all of the set was the operator's own work. A FreePBX SQL injection script is held as well, with no result I can report.

</details>

---

## 8. Static Analysis: Component Inventory
{: .hl-tier-3}
{: .hl-tab-chain}

The indicator feed carries 30 script hashes. A hash finds an exact copy only, because one edited character changes it. The rules on the detection page look for behaviour and shared text instead. I left out hashes of files that would point to the server I withhold.

<details markdown="1" class="hl-teardown"><summary>The main scripts by role</summary>

| Group | Examples | Role |
|---|---|---|
| FreeSWITCH senders | `t1.py`, `t2.py`, `t4.py`, `t202.py` | Send commands through the flaw, collect files, list servers that answer 202 |
| Stop-message senders | `fsprobe.py`, `sh.py`, `chk.py` | Send a stop message in one of two forms, one with a process kill |
| Collection and upload | `a.sh`, `s2.sh`, `recv2.py` | Dump the phone database, pack and upload, receive uploads |
| Guessing and login tests | `esa.py`, `sipx.py` | Try passwords on the event socket, XML-RPC and SIP |
| Other products and calls | `u7.py`, `k.sh`, `fsdial.py` | FreePBX, Issabel and ASTPP tools, and the call tools |

A file name is a poor guide here, so judge a file by its hash or its content. Many of the senders write the same one-letter sender name into the message, which points to a common origin for the code.

</details>

None of the scripts I searched adds a user, sets a scheduled job, removes logs or holds ransom text. The search covered the later script and command files I hold, by pattern. One script would insert a gateway into a phone server's database and reload it, and I cannot show that it ran.

---

## 9. MITRE ATT&CK Mapping
{: .hl-tier-2}
{: .hl-tab-chain}

The mapping runs from mass scanning to data leaving the servers, and it is thin on staying in and hiding. The table holds 42 rows. 28 are OBSERVED, which means a file, a reply or a log shows the act, and an attempt that failed or has no shown result counts too. Those seven rows start with "Attempt only". 14 are INFERRED, which means the operator held a tool or a list for it and no result is held. None is NOT SHOWN, the label for a limit with no effect claimed.

One technique is left out of the table. Endpoint Denial of Service (T1499) stands at LOW, because a server reported success to a hang-up of every call and nothing shows that calls were cut.

<details markdown="1" class="hl-teardown"><summary>42 technique rows, with status and confidence</summary>

| Tactic / Technique | Name | Status | Conf. | Evidence |
|---|---|---|---|---|
| Reconnaissance / T1595.001 | Scanning IP Blocks | OBSERVED | HIGH | Large address lists scanned for SIP and service ports |
| Reconnaissance / T1595.002 | Vulnerability Scanning | OBSERVED | HIGH | Attempt only: `api+` probes sent across large target lists, 202 replies logged |
| Reconnaissance / T1595.003 | Wordlist Scanning | OBSERVED | HIGH | Ten fixed web paths requested on 57 hosts |
| Reconnaissance / T1596.005 | Scan Databases | INFERRED | MODERATE | Export from an internet-scan database, a list of SIP hosts |
| Reconnaissance / T1590.005 | IP Addresses | INFERRED | MODERATE | Saved registry lookup of the prefixes a network announces |
| Reconnaissance / T1594 | Search Victim-Owned Websites | OBSERVED | MODERATE | One company's public web app bundle and its API paths |
| Reconnaissance / T1589.002 | Email Addresses | INFERRED | MODERATE | List of ten staff e-mail addresses of one company |
| Reconnaissance / T1593.002 | Search Engines | INFERRED | MODERATE | Scripts that collect results from two search engines |
| Resource Development / T1583.003 | Virtual Private Server | OBSERVED | MODERATE | Tools and listeners on hosting-provider servers |
| Resource Development / T1587.003 | Digital Certificates | INFERRED | HIGH | Self-signed two-day certificate named by a listener script |
| Resource Development / T1588.005 | Exploits | INFERRED | HIGH | Issabel exploit script with a third party's banner |
| Resource Development / T1588.007 | Artificial Intelligence | INFERRED | MODERATE | Code style and wording that fit an AI assistant |
| Initial Access / T1190 | Exploit Public-Facing Application | OBSERVED | HIGH | `api+` SIP messages (CVE-2026-116779), FreePBX socket flaw |
| Initial Access / T1078.001 | Default Accounts | OBSERVED | HIGH | Default XML-RPC logins, configuration returned |
| Initial Access / T1078 | Valid Accounts | OBSERVED | HIGH | Attempt only: database passwords from settings files, five hosts, all refused |
| Execution / T1059.004 | Unix Shell | OBSERVED | HIGH | Shell pipelines through the FreeSWITCH `system` command |
| Execution / T1059.006 | Python | INFERRED | MODERATE | Sender variant that signals back with Python |
| Persistence / T1098 | Account Manipulation | INFERRED | HIGH | Script that would overwrite a billing panel admin password |
| Credential Access / T1003.008 | /etc/passwd and /etc/shadow | OBSERVED | HIGH | Account file from 41 servers, password hashes from three |
| Credential Access / T1552.001 | Credentials In Files | OBSERVED | HIGH | Phone and gateway passwords in configuration files |
| Credential Access / T1110.001 | Password Guessing | OBSERVED | MODERATE | 248 phone accounts marked verified by the operator's tool |
| Credential Access / T1110.002 | Password Cracking | INFERRED | HIGH | `esa.py`, optional offline cracking of SIP hashes |
| Credential Access / T1110.003 | Password Spraying | OBSERVED | HIGH | Attempt only: one password tried against many phone accounts, none accepted |
| Credential Access / T1606 | Forge Web Credentials | OBSERVED | MODERATE | Attempt only: forged access token in requests to Issabel servers |
| Credential Access / T1528 | Steal Application Access Token | OBSERVED | MODERATE | Attempt only: FreePBX API token leak check on 61 addresses, no token held |
| Discovery / T1033 | System Owner/User Discovery | OBSERVED | HIGH | `id` run on servers, user name returned |
| Discovery / T1082 | System Information Discovery | OBSERVED | HIGH | `uname` output returned |
| Discovery / T1083 | File and Directory Discovery | INFERRED | HIGH | Scripts that search for telephone configuration files |
| Collection / T1005 | Data from Local System | OBSERVED | HIGH | Files and configuration, one table of 703,886 numbers (inferred) |
| Collection / T1213.006 | Databases | OBSERVED | HIGH | Phone-system databases queried, dumps returned |
| Collection / T1119 | Automated Collection | OBSERVED | HIGH | Scripts that pull several file sets and save every reply |
| Collection / T1074.001 | Local Data Staging | INFERRED | HIGH | `s2.sh`, configuration packed into temporary files |
| Collection / T1560.001 | Archive via Utility | INFERRED | MODERATE | Number table received at the size of its gzip and base64 form |
| Command and Control / T1095 | Non-Application Layer Protocol | OBSERVED | HIGH | Pings and raw UDP data to the listeners |
| Command and Control / T1071.001 | Web Protocols | OBSERVED | MODERATE | Results returned to a listener on TCP 80 |
| Command and Control / T1132.001 | Standard Encoding | OBSERVED | HIGH | File contents base64-encoded before sending |
| Command and Control / T1571 | Non-Standard Port | OBSERVED | MODERATE | Output received on random high ports |
| Command and Control / T1105 | Ingress Tool Transfer | INFERRED | MODERATE | `recv2.py` and a sender written to fetch a script |
| Exfiltration / T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | OBSERVED | HIGH | File contents sent unencrypted over UDP and TCP |
| Exfiltration / T1030 | Data Transfer Size Limits | OBSERVED | MODERATE | Long results cut into numbered parts |
| Impact / T1489 | Service Stop | OBSERVED | HIGH | Attempt only: 516 address and port pairs accepted a stop message, no stop shown |
| Impact / T1496 | Resource Hijacking | OBSERVED | MODERATE | Attempt only: outbound calls started from one server, none shown billed |

</details>

---

## 10. Infrastructure: Three Attack Servers
{: .hl-tier-2}
{: .hl-tab-timeline}

Three attack servers belong to one operation, and I hold that at HIGH. I publish two of the addresses. I withhold the third address from this page.

| Server | Role | Confidence |
|---|---|---|
| 192[.]210[.]214[.]175 | Listener for returned data | HIGH |
| 205[.]234[.]152[.]230 | Scanning, FreePBX tools and the call session | HIGH |
| Third server, address withheld | Collection from phone servers | HIGH |

The link rests on a large set of working files that the servers share, equal or close to equal. I base it on the whole set and not on any single file. Of 478 gateway targets in one list I hold, 476 also stand in files from elsewhere in the operation, so data taken in one part of it was held for use in another.

A shared kit could explain the lists alone, and I keep that only as a small doubt.

Both published addresses sit with a large United States hosting provider, in network AS36352. The second one looks rented (MODERATE). It appears in public honeypot lists from September 1, 2026, when someone else may have been the tenant, so those listings do not date this operation. Put a date on any block, because a rented address passes to someone else. I found no domain name that belongs to the operator (MODERATE).

---

## 11. Timeline
{: .hl-tier-2}
{: .hl-tab-timeline}

The operator was at work within weeks of the advisory, and the last dated work is from the day before I wrote this. The dates for the operation are bounds. They do not show when it started or whether it has stopped.

| Date (UTC) | Observation |
|---|---|
| July 14, 2026 | The flaw is described on the public FreeSWITCH issue tracker, and a comment says a login does not stop it |
| August 31, 2026 | Enable Security reports servers taken over through this path |
| October 28, 2026 | The maker, SignalWire, publishes its advisory |
| November 9, 2026 | CISA lists the flaw as exploited |
| November 11, 2026 | The operation is at work no later than this day, by a scan list that I infer is the operator's (HIGH for the bound) |
| November 13, 2026 | Content had come back from phone servers no later than this day, by the date the files were captured |
| December 16, 2026 | One outbound call from a phone server ends on a carrier error, and a hang-up of every call is reported as a success |
| December 19, 2026 | The stop-message scripts and their output exist no later than this day |
| December 24, 2026 | Last dated work. Logins from known servers were gathered, and a sweep of known servers returned nothing |
| December 25, 2026 | Notices sent to four national teams, and a question to Shadowserver |

Why the December 24 sweep came back empty cannot be told, and neither can whether the operator still has access.

---

## 12. Threat Actor Assessment
{: .hl-tier-2}
{: .hl-tab-attribution}

The actor is unknown, and the evidence is INSUFFICIENT to name anyone. When I write "the operator" I mean the operation, and one person or several cannot be told. I put no percentage on this, because there is no named candidate to put one on.

What I can say is narrower. The work was not authorised (HIGH). Whole subscriber tables were taken, passwords were guessed against a company's staff, foreign calls were tried, and I found no scope, client or contact text. Whoever ordered or used the tools reads Arabic (MODERATE), because Arabic text stands in 51 of 388 tools and 12 of 132 logs. That names no person, group or country.

| Hypothesis | Inconsistencies | Where it stands |
|---|---|---|
| Unknown operation, not authorised | 0 | Best fit, partly because it claims so little |
| A known phone-fraud group | 2 | Not supported. No tool, name or string of such a group was found |
| Signs planted to mislead | 2 | Weak, because a planted trail should point at someone. Not excluded |
| An authorised tester or researcher | 5 | Weakest. No scope or client text, and whole subscriber tables taken |

I searched the operator's files for 97 published marks of four actors, such as addresses, file names and hashes. Those are 97 searched entries and not 97 independent signs. Two hit, a public request-logging service and one address inside long scan lists, and neither is a link. A known group with new scripts would leave the same record, so "unknown" does not mean "new".

### What the operator was after

Money from other people's phone service is the best fit, at MODERATE. That means placing calls through someone else's server or selling the access, and which of the two cannot be told. Gateway settings and logins were carried from server to server, call tools were held, and calls were started. I hold no payment, price, sale or billed call, and that is what keeps this from going higher.

| Hypothesis | Inconsistencies | Where it stands |
|---|---|---|
| Money from phone service, by calls or by selling the access | 1 | Leading, MODERATE |
| Theft or sale of data for its own sake | 3 | Runner-up, still open. Sale of the data is LOW |
| Disruption for its own sake | 4 | LOW as the goal, not excluded as part of the motive |
| Removing rivals or covering tracks | 4 | No support in the files |
| Testing only | 4 | Best reading of the stop messages, and does not explain the data taken |

The lead over data theft is thin. It rests on the calls and the call tools, and on the hang-up counting against theft, and the ties of both acts to this operator are inferred. If those acts were someone else's, the two would stand level.

I read the motive wider than the table does, and the section on the shutdown attempts gives that view as mine.

### What would move these calls

| Call | What would change it |
|---|---|
| The actor is unknown | A named account on the rental or login records, or the same working files on a server tied to a known group |
| The work was not authorised | A scope letter from any target |
| Money is the aim | Carrier records of completed calls would raise it. A price list or a buyer would move it towards sale |
| Disruption was not shown to be the goal | Outage records from owners with times, or a wide send of the working stop form |

---

## 13. Indicators of Compromise
{: .hl-tier-2}
{: .hl-tab-indicators}

The two attack addresses and the `fsauto/3` client name are the indicators to search for on the network. The full list is in the [indicator feed](/ioc-feeds/freeswitch-api-chat-iocs.json). It carries 38 operator-side indicator entries, which are 30 script hashes, 2 addresses, 1 client name and 5 file paths.

| Indicator | What it is | Confidence | Action |
|---|---|---|---|
| 192[.]210[.]214[.]175 | Attack server and listener, last dated work December 24, 2026 | HIGH | Block, with a date on the entry |
| 205[.]234[.]152[.]230 | Second attack server, last dated work December 16, 2026 | HIGH | Block, with a date on the entry |
| `fsauto/3` | Client name sent over SIP and HTTP by a guessing tool | HIGH | Hunt |
| `/dev/shm/q.php` and `/tmp/q.php` | PHP helper of the database dump script | MODERATE | Hunt |
| `/tmp/l.tgz` | Archive of the upload script, present only if it ran | MODERATE | Hunt |
| `/tmp/p.*` | Upload parts of the same script, a short and generic name | LOW | Hunt, expect false alarms |
| `/var/www/html/cve.txt` | Output file named in an Issabel script | MODERATE | Hunt |

The feed also lists webhook[.]site, a public request-logging service named in two of the scripts. It is there to hunt on. Do not block it because of this report. Phone servers that were victims are not in the feed, and they must not be blocked as if they were the operator's.

Finding neither address does not clear you, because the operation also used a server I do not list.

---

## 14. Detection and Response Guidance
{: .hl-tier-2}
{: .hl-tab-indicators}

Hunt first for a shell started by FreeSWITCH. In my lab a stock server handled registrations, messages and a call without starting any other program, so a shell under it deserves a look. A shell is not the only result. The maker's advisory says the same message can also reach inline Lua and other FreeSWITCH commands. These need not start any program, so no shell does not mean no break-in.

A busy server with custom scripts can behave differently, and I have not measured false alarms on one.

The [detection page](/hunting-detections/freeswitch-api-chat-detections/) carries 52 rules, 15 YARA (7 detection, 8 hunting), 11 Sigma (2 detection, 9 hunting) and 26 Suricata (13 detection, 13 hunting). A network hit on a request shows an attempt. A process hit is a sign that a command ran. No rule was shown firing on a victim's or the operator's live traffic.

Public rules for this flaw exist already, by ARPSyndicate, al4n4n and CyberThreatNet, and I did not compare mine with them line by line.

### What to hunt

- A SIP message whose recipient begins `api+`, in plain or encoded form.
- The process `freeswitch` starting a shell, a network tool, or `psql` or `mysql`.
- A burst of outbound call commands on the server itself.
- Connections from outside to the event socket on port 8021, or to the `/RPC2` path.
- Command output leaving the server as raw UDP or as a long base64 web path.

### Response categories

- Isolate the phone server and take an image before anyone changes it.
- Rotate every credential the phone configuration held.
- Involve the carrier early, because it sees calls that the server's own records can miss.

I found no persistence in the scripts I searched, so there is no single leftover file to look for. That search did not cover commands typed by hand.

### Coverage Gaps

The network rules cannot see inside encrypted SIP. They also miss a call start or a hang-up that runs on the server itself, which is the route this operator used for the calls. An accepted event-socket login leaves no line in the FreeSWITCH log. The process rules need a parent process named `freeswitch`. The rules for guessing and dialling count bursts only.

---

## 15. Recommendations
{: .hl-tier-1}
{: .hl-tab-indicators}

If you see signs of a break-in, take the server off the network and image it first, then close the flaw. If you see none, close the flaw today and look back afterwards. The steps are in Section 2.

1. Close the flaw today, by upgrade or by turning chat off, after the image if you already see signs of a break-in.
2. Look back to at least November 11, 2026, the earliest date I can tie to this operation. Others were using the flaw before then, so go further back if your logs allow it.
3. If there is any sign that a command ran, change every password in the phone configuration and tell your carrier.
4. After that, take the event socket and XML-RPC off the internet and keep the phone server away from systems it does not need.

The hard part in practice is the passwords. A phone system can hold a login for every desk phone, and each device has to be changed to match. It is slow work, and it is the step that takes the stolen data's value away.

---

## 16. Confidence Summary and Evidence Gaps
{: .hl-tier-2}
{: .hl-tab-confidence}

What was done to the servers is well supported. Who did it is not, and why is only partly so.

| Claim | Confidence | What would change it |
|---|---|---|
| Content came back from 528 phone server addresses, as a floor | HIGH | Returned files shown to be made up |
| CVE-2026-116779 was the way in on at least 169 of 886 addresses | HIGH | Request logs from those servers that show another route |
| The 703,886 number records left through one server | HIGH, inferred | Traffic records from that server that show no such transfer |
| Three attack servers are one operation | HIGH | A public kit that contains the same working files |
| The work was not authorised | HIGH | A scope letter from any target |
| 516 address and port pairs accepted a stop message | HIGH | Replies shown to come from something other than a phone server |
| The doubled form is what was sent to the 516 | Inferred, no level given | A log that holds the request |
| The stop messages served as a test | MODERATE | A wide send of the working form |
| The aim was money from phone service | MODERATE | Completed calls on a carrier's records, or a buyer |
| An AI assistant wrote much of the code | MODERATE | The operator's own session history |
| Disruption was the goal | LOW | Outage records from owners, with times |
| Calls were cut by the hang-up of every call | LOW | Call records from that server |
| Who the actor is | INSUFFICIENT | A name on a rental, login or payment record |

### The gap that matters most

The distance between "accepted" and "stopped" is the one to keep in mind. 516 is a solid count of replies, and it says nothing solid about effect. The motive has the same kind of gap. The calls point to money, and I have no record of anyone being paid.

### What is missing

- For 690 of the 886 addresses the way in is not shown. Request logs from owners would settle it.
- No owner outage report is held, so real harm from the stop messages is unknown.
- No carrier bill or call record is held, so completed calls can be neither shown nor ruled out.
- Part of the oldest material is missing, so the start of the operation is open.
- The grades, the ways in and the dates were not checked by a second reader who worked blind.
- One commercial catalogue of threat actors, paid reporting, forums and most non-English sources were not searched.
- The Arabic was found by word list and was not read by a native speaker.

### The source base

Most of this rests on the operator's own scripts, logs and returned data, with lab tests of the flaw beside them. That is strong for what was sent and what came back. It is weak for effect, because the victims' side is missing. The judgment that depends most on a single act is the motive, since the calls carry much of its weight and their tie to the operator is inferred. Public sources agree on the flaw and its fix, and I found no source that disagrees.

---

## 17. References
{: .hl-tier-2}
{: .hl-tab-confidence}

I found no publication on this operator, these scripts, or a campaign that took data from hundreds of FreeSWITCH servers. That was a limited search and I claim no novelty. The flaw, its use in the wild and the limits of a login were all published by others before me.

The flaw and its use:

- SignalWire (2026): "[GHSA-mg63-h38w-8p9p](https://github.com/signalwire/freeswitch/security/advisories/GHSA-mg63-h38w-8p9p)" - the maker's advisory, which credits Örn Arnarson and Gunnlaugur.
- FreeSWITCH issue tracker (2026): "[Issue 3078](https://github.com/signalwire/freeswitch/issues/3078)" - the public report by qwxingren, with greenbea's comment that a login does not stop it.
- CISA (2026): "[Known Exploited Vulnerabilities catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)" - lists CVE-2026-116779 since November 9, 2026.
- Enable Security (2026): "[August newsletter](https://www.enablesecurity.com/newsletter/2026-08-rtcsec-news/)" - servers taken over through this path.
- HoneyLabs (2026): "[FreeSWITCH SIP To header shell commands](https://honeylabs.net/blog/freeswitch-sip-to-header-shell-commands)" - other senders seen by one sensor in the same weeks.
- Previdian (2026): "[Uncovering an Artex-linked offensive operation in the wild](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/)" - failed attempts against seven servers.
- DeathShotXD (2026): "[SIP2Shell](https://github.com/DeathShotXD/SIP2Shell)" - a write-up on which message forms work.

Phone systems and fraud after a break-in:

- Check Point Research, November 2020, a report on hacked Asterisk phone servers - how access to phone servers is turned into paid calls. It concerns another product, and I draw no link to this operator.
- Cyble, October 28, 2026, a report on hijacked phone systems - stolen carrier logins used from the attacker's own machine. The same limit applies.
- Unit 42 (2026): "[AI-assisted cybercrime analysis](https://unit42.paloaltonetworks.com/ai-assisted-cybercrime-analysis/)" - a different actor planning phone fraud with AI-written tools.

Credit also goes to the FreePBX advisory reporters, and to Rishi of Shadowserver and VulnCheck for the Issabel flaw.

---

© 2026 Joseph, The Hunters Ledger. Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), free to republish and adapt, including commercially, with attribution to The Hunters Ledger and a link to the original.
