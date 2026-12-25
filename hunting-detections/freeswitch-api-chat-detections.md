---
title: "Detection Rules — Mass Exploitation of the FreeSWITCH API Chat Flaw: Data Taken From Hundreds of Phone Servers"
date: '2026-12-25'
layout: post
permalink: /hunting-detections/freeswitch-api-chat-detections/
hide: true
unlisted: true
sitemap: false
---

**Campaign:** Mass-Exploitation-of-the-FreeSWITCH-API-Chat-Flaw
**Date:** 2026-12-25
**Author:** The Hunters Ledger
**License:** CC BY 4.0
**Reference:** https://the-hunters-ledger.com/reports/freeswitch-api-chat/

---

## Detection Coverage Summary

| Rule Type | Detection | Hunting | MITRE Techniques Covered | Atomics to feed |
|---|---|---|---|---|
| YARA | 7 | 8 | T1030, T1071.001, T1074.001, T1078.001, T1083, T1110.001, T1110.002, T1119, T1132.001, T1190, T1213.006, T1496, T1552.001, T1588.005, T1606 | 30 |
| Sigma | 2 | 9 | T1003.008, T1005, T1033, T1048.003, T1059.004, T1071.001, T1074.001, T1078.001, T1082, T1095, T1105, T1190, T1213.006, T1496, T1552.001, T1560.001 | 5 |
| Suricata | 13 | 13 | T1030, T1048.003, T1059.004, T1071.001, T1078.001, T1110.001, T1110.003, T1132.001, T1190, T1489, T1496, T1499, T1552.001, T1595.002, T1606 | 3 |

> **Detection vs Hunting:** *Detection rules* are precise enough to alert on. *Hunting rules* are broader: expect to review the hits.

**What a hit means**

- A network rule on a request shows an attempt.
- Sid 1000013 shows a login accepted. Sids 1000022 and 1000023 and the process rules are signs that a command ran.
- A YARA hit shows the file is such a tool, not that it ran.
- Silence proves nothing over TLS.

**Fix first.** On our own stock builds FreeSWITCH 1.11.3 refused the message, and `enable-chat=false` stopped the command on 1.11.2. Requiring a login did not. The server still answers 202 with chat off.

**Credit.** Public rules for CVE-2026-116779 exist: Suricata rules by ARPSyndicate and al4n4n, Sigma rules by CyberThreatNet and al4n4n. Snort rule 1-53469 covers the XML-RPC default login. We did not compare ours with them line by line.

**How these were tested.** The YARA rules had 0 hits on 6,796 clean files. The Suricata file passed `suricata -T`, and `sigma check` reported 0 errors. No rule was shown firing on a victim's or the operator's live traffic. The real hits came from our own stock 1.11.2 server and our own clients.

---

## YARA Rules

### Detection Rules

#### HKTL_FreeSWITCH_ApiChat_SIP_Sender_Dec26

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190, T1119  
**Confidence:** HIGH  
**False Positives:** Public proof-of-concept and test tools for the same flaw  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 72 of the 4,741 case files searched  
**Validation:** Fires on our synthetic test file for this rule; the 6,796 clean files must not fire  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule HKTL_FreeSWITCH_ApiChat_SIP_Sender_Dec26 {
   meta:
      description = "Detects a script that builds a SIP MESSAGE whose To user selects the FreeSWITCH api chat proto (CVE-2026-116779)"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-24"
      family = "FreeSWITCH-API-Chat"
      id = "5aa2219a-1e67-5131-be11-121c2f796109"
   strings:
      $u1 = "sip:api+" ascii nocase
      $u2 = "'api+" ascii
      $u3 = "\"api+" ascii
      $m1 = "MESSAGE " ascii
      $m2 = "SIP/2.0" ascii
      $c1 = "import socket" ascii
      $c2 = "sendto(" ascii
      $c3 = "sendall(" ascii
      $c4 = "/dev/udp/" ascii
      $c5 = "/dev/tcp/" ascii
      $c6 = "socket.socket(" ascii
      $c7 = "create_connection(" ascii
   condition:
      filesize < 200KB and
      1 of ($u*) and all of ($m*) and
      1 of ($c*)
}
```

#### HKTL_FreeSWITCH_Fsauto_Guesser_Dec26

**Tier:** Detection  
**Robustness:** 2  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1110.001, T1110.002, T1083  
**Confidence:** HIGH  
**False Positives:** None seen in 6,796 clean files; no public SIP or PBX testing tools were in that set  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 2 of the 4,741 case files searched  
**Validation:** Fires on our synthetic test file for this rule; the 6,796 clean files must not fire  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule HKTL_FreeSWITCH_Fsauto_Guesser_Dec26 {
   meta:
      description = "Detects the fsauto FreeSWITCH password guessing and takeover script by its User-Agent and result file names"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-24"
      family = "fsauto"
      id = "34efa90b-c6a4-53f1-bed4-0ad66fc0fb88"
   strings:
      $ua = "fsauto/3" ascii
      $o1 = "A1_HASHES" ascii
      $o2 = "GWCREDS" ascii
      $o3 = "OPENPROXY" ascii
      $o4 = "REG_OK" ascii
      $o5 = "XMLCURL" ascii
   condition:
      filesize < 500KB and
      ($ua and 1 of ($o*)) or
      (filesize < 500KB and 4 of ($o*))
}
```

#### HKTL_FusionPBX_Credential_Dump_Script_Dec26

**Tier:** Detection  
**Robustness:** 2  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1552.001, T1213.006, T1083  
**Confidence:** HIGH  
**False Positives:** None seen in 6,796 clean files; no public SIP or PBX testing tools were in that set  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 5 of the 4,741 case files searched  
**Validation:** Fires on our synthetic test file for this rule; the 6,796 clean files must not fire  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule HKTL_FusionPBX_Credential_Dump_Script_Dec26 {
   meta:
      description = "Detects the PBX credential dump shell family: reads the FusionPBX or PBX database settings and dumps gateway, extension and device passwords, with a dropped PHP helper when no database client is present"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-24"
      family = "FreeSWITCH-API-Chat"
      id = "0ea71f10-ce6d-5d2f-9d1a-77a8f8861f6e"
   strings:
      $a = "/etc/fusionpbx" ascii
      $q1 = "/dev/shm/q.php" ascii
      $t1 = "v_gateways" ascii
      $t2 = "v_extensions" ascii
      $t3 = "v_device_lines" ascii
      $e = "PDOERR|" ascii
      $g = "==GW" ascii
      $x = "==XML" ascii
      $p = "PGPASSWORD=" ascii
      $m = "MYSQL_PWD=" ascii
   condition:
      filesize < 100KB and $q1 and
      (($a and 2 of ($t*)) or 3 of ($e,$g,$x,$p,$m))
}
```

#### HKTL_FreeSWITCH_ApiChat_Encoding_Sender_Dec26

**Tier:** Detection  
**Robustness:** 2  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190  
**Confidence:** HIGH  
**False Positives:** None seen in 6,796 clean files; no public SIP or PBX testing tools were in that set  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 11 of the 4,741 case files searched  
**Validation:** Fires on our synthetic test file for this rule; the 6,796 clean files must not fire  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule HKTL_FreeSWITCH_ApiChat_Encoding_Sender_Dec26 {
   meta:
      description = "Detects the sender that percent-encodes the command into the To user; this form runs on 1.11.2 when the message is accepted (matched on the encoding step)"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-25"
      family = "FreeSWITCH-API-Chat"
      id = "3972672a-d2b7-5f2c-ac95-b852284c2f32"
   strings:
      $m1 = "MESSAGE %s SIP/2.0" ascii
      $m2 = "'MESSAGE'" ascii
      $s = "system sh -c" ascii
      $q = /quote\(\s?(inner|"system sh -c)/ ascii
   condition:
      filesize < 200KB and
      1 of ($m*) and $s and $q
}
```

#### HKTL_FreeSWITCH_ApiChat_PlusJoin_Sender_Dec26

**Tier:** Detection  
**Robustness:** 2  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190  
**ATT&CK Note:** The case map lists no rule of this name; the id is the behaviour the tool carries out. This form ran nothing on our 1.11.2.  
**Confidence:** HIGH  
**False Positives:** None seen in 6,796 clean files; no public SIP or PBX testing tools were in that set  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 2 of the 4,741 case files searched  
**Validation:** Fires on our synthetic test file for this rule; the 6,796 clean files must not fire  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule HKTL_FreeSWITCH_ApiChat_PlusJoin_Sender_Dec26 {
   meta:
      description = "Detects the same sender that joins the command with plus signs; this form runs nothing on 1.11.2 but shows the tool was present"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-25"
      family = "FreeSWITCH-API-Chat"
      id = "1ca313ab-caa9-5450-b7bc-df9d76df6ab2"
   strings:
      $m = "MESSAGE %s SIP/2.0" ascii
      $s = "system sh -c" ascii
      $p = /inner\.replace\(\s?' ',\s?'\+'\)/ ascii
      $b = "urlsafe_b64decode" ascii
   condition:
      filesize < 200KB and
      all of them
}
```

#### HKTL_FreePBX_UCP_Socket_Injector_Dec26

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190  
**ATT&CK Note:** Public advisory for this route: CVE-2026-73665.  
**Confidence:** HIGH  
**False Positives:** None seen in 6,796 clean files; no public SIP or PBX testing tools were in that set  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 5 of the 4,741 case files searched  
**Validation:** Fires on our synthetic test file for this rule; the 6,796 clean files must not fire  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule HKTL_FreePBX_UCP_Socket_Injector_Dec26 {
   meta:
      description = "Detects a script that injects a manager action through the FreePBX UCP conferences socket"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-25"
      family = "FreeSWITCH-API-Chat"
      id = "cb8ee27a-6234-52e3-ac6f-b43197617791"
   strings:
      $a = "42/conferences," ascii
      $o = "Action: Originate" ascii
      $s = "Application: System" ascii
      $io = "/socket.io/" ascii
   condition:
      filesize < 200KB and
      all of them
}
```

#### HKTL_FreePBX_UCP_Template_Account_Login_Dec26

**Tier:** Detection  
**Robustness:** 2  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1078.001  
**ATT&CK Note:** Public advisory for this account: CVE-2026-46376.  
**Confidence:** HIGH  
**False Positives:** None seen in 6,796 clean files; no public SIP or PBX testing tools were in that set  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 14 of the 4,741 case files searched  
**Validation:** Fires on our synthetic test file for this rule; the 6,796 clean files must not fire  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule HKTL_FreePBX_UCP_Template_Account_Login_Dec26 {
   meta:
      description = "Detects a script that logs in to FreePBX UCP with the endpoint module template account; no held file shows a login accepted"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-25"
      family = "FreeSWITCH-API-Chat"
      id = "188c9672-8f19-5c12-98ae-a25c1890ea2d"
   strings:
      $u = "FreePBXUCPTemplateCreator" ascii
      $p = "/ucp/" ascii
      $a = "ajax.php" ascii
      $r = "\"status\":true" ascii
      $t = "name=\"token\"" ascii
      $php = "<?php"
   condition:
      filesize < 200KB and
      $u and $p and 1 of ($a,$r,$t) and not $php
}
```

### Hunting Rules

#### SUSP_SIP_HandBuilt_MESSAGE_Sender_Dec26

**Tier:** Hunting  
**Robustness:** 1  
**ATT&CK Coverage:** T1190  
**ATT&CK Note:** The case map lists no rule of this name; the id is the behaviour the tool carries out.  
**Confidence:** MODERATE  
**False Positives:** None seen in 6,796 clean files; no public SIP or PBX testing tools were in that set  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 53 of the 4,741 case files searched  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule SUSP_SIP_HandBuilt_MESSAGE_Sender_Dec26 {
   meta:
      description = "Detects the hand-written SIP MESSAGE template shared by one operator's scripts, with a fixed one-letter sender and tag"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-24"
      family = "FreeSWITCH-API-Chat"
      id = "ba791ece-fa7d-56de-a826-c5bcdafb4dda"
   strings:
      $f = "From: <sip:p@" ascii
      $g = "From: sip:p@" ascii
      $t = ";tag=1" ascii
      $c = "CSeq: 1 MESSAGE" ascii
   condition:
      filesize < 200KB and
      ($f or $g) and $t and $c
}
```

#### SUSP_Script_Telephony_Config_Upload_TOK_Dec26

**Tier:** Hunting  
**Robustness:** 1  
**ATT&CK Coverage:** T1074.001, T1030  
**Confidence:** MODERATE  
**False Positives:** None seen in 6,796 clean files; no public SIP or PBX testing tools were in that set  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 1 of the 4,741 case files searched  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule SUSP_Script_Telephony_Config_Upload_TOK_Dec26 {
   meta:
      description = "Detects a short shell script that archives telephony configuration and uploads it in parts to a /TOK/ web path"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-24"
      family = "FreeSWITCH-API-Chat"
      id = "0c10fba5-37be-590b-8b5a-735db959ff84"
   strings:
      $z = "/tmp/l.tgz" ascii
      $p = "/TOK/" ascii
      $d = "/etc/asterisk" ascii
      $c = "curl " ascii
   condition:
      filesize < 10KB and
      all of them
}
```

#### HKTL_Script_Base64_URL_Path_Return_Dec26

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1071.001, T1132.001  
**Confidence:** MODERATE  
**False Positives:** Other scripts that return encoded output in a URL  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 53 of the 4,741 case files searched  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule HKTL_Script_Base64_URL_Path_Return_Dec26 {
   meta:
      description = "Detects a command line that returns output as base64 in a URL path by curl, wget or netcat"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-25"
      family = "FreeSWITCH-API-Chat"
      id = "be772858-3621-549e-9a95-98e083ade57c"
   strings:
      $t = "tr \"+/\" \"-_\"" ascii
      $b = "base64 -w" ascii
      $x = "xargs -I{}" ascii
      $k = "{TOK}" ascii
   condition:
      filesize < 200KB and
      $t and $b and ($x or $k)
}
```

#### SUSP_Issabel_Pbxapi_Token_Forge_Tool_Dec26

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1588.005, T1606  
**ATT&CK Note:** Public advisory for this route: CVE-2026-89026. The tool carries a third party's banner.  
**Confidence:** MODERATE  
**False Positives:** Public research and test tools of the same shape  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 2 of the 4,741 case files searched  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule SUSP_Issabel_Pbxapi_Token_Forge_Tool_Dec26 {
   meta:
      description = "Detects a tool that forges a token for the Issabel pbxapi and asks it to originate a system command (public research tool shape)"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-25"
      family = "FreeSWITCH-API-Chat"
      id = "f875fdb3-d65e-5170-8b61-f24a8c5a8bda"
   strings:
      $a = "/pbxapi" ascii
      $o = "manager/originate" ascii
      $h = "HS256" ascii
      $s = "application=System" nocase ascii
   condition:
      filesize < 200KB and
      all of them
}
```

#### SUSP_SIP_Digest_MESSAGE_Sender_Dec26

**Tier:** Hunting  
**Robustness:** 1  
**ATT&CK Coverage:** T1190  
**ATT&CK Note:** The case map lists no rule of this name; the id is the behaviour the tool carries out.  
**Confidence:** MODERATE  
**False Positives:** None seen in 6,796 clean files; no public SIP or PBX testing tools were in that set  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 3 of the 4,741 case files searched  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule SUSP_SIP_Digest_MESSAGE_Sender_Dec26 {
   meta:
      description = "Detects a hand-built SIP MESSAGE sender that answers the authentication challenge with a login given to it"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-25"
      family = "FreeSWITCH-API-Chat"
      id = "26d9a72a-7736-5755-af16-592debaf5669"
   strings:
      $f = "From: <sip:%s@%s>;tag=1" ascii
      $c = "CSeq: 1 MESSAGE" ascii
      $h = "md5(\"MESSAGE:\"+" ascii
      $d = "Digest username=" ascii
   condition:
      filesize < 200KB and
      all of them
}
```

#### HKTL_FreeSWITCH_FsCli_Bulk_Dialler_Dec26

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1496  
**Confidence:** MODERATE  
**False Positives:** Load-test scripts built the same way  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 1 of the 4,741 case files searched  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule HKTL_FreeSWITCH_FsCli_Bulk_Dialler_Dec26 {
   meta:
      description = "Detects a shell script that keeps many outbound calls open through fs_cli and redials without end"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-25"
      family = "FreeSWITCH-API-Chat"
      id = "e3f8fbf4-e5a0-554b-a279-5a00b48c4150"
   strings:
      $f = "fs_cli" ascii
      $o = "originate " ascii
      $e = "endless_playback" ascii
      $s = "sched_hangup" ascii
      $w = "while true" ascii
   condition:
      filesize < 20KB and
      all of them
}
```

#### SUSP_FreeSWITCH_EventSocket_Password_Sprayer_Dec26

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1110.001  
**Confidence:** MODERATE  
**False Positives:** Security test scripts for the event socket  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 1 of the 4,741 case files searched  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule SUSP_FreeSWITCH_EventSocket_Password_Sprayer_Dec26 {
   meta:
      description = "Detects a script that tries passwords on the FreeSWITCH event socket and sends a command after a login"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-25"
      family = "FreeSWITCH-API-Chat"
      id = "4a59178e-13be-506e-8120-3ce7805e6a2b"
   strings:
      $p = "8021" ascii fullword
      $a = "\"auth \"+" ascii
      $r = "command/reply" ascii
      $c = "api " ascii
      $t = "ThreadPoolExecutor" ascii
   condition:
      filesize < 20KB and
      all of them
}
```

#### SUSP_FreeSWITCH_XMLRPC_Configuration_Pull_Dec26

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1078.001  
**Confidence:** MODERATE  
**False Positives:** An administrator's own XML-RPC configuration script  
**Blind Spots:** Matches scripts on disk, not traffic; an edited or packed copy can miss. Hit 4 of the 4,741 case files searched  
**Deployment:** File scan of servers, web roots, temporary folders and recovered tool sets  

```yara
rule SUSP_FreeSWITCH_XMLRPC_Configuration_Pull_Dec26 {
   meta:
      description = "Detects a script that requests the whole FreeSWITCH configuration over XML-RPC with a login"
      license = "CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/"
      author = "The Hunters Ledger"
      reference = "https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/"
      date = "2026-12-25"
      family = "FreeSWITCH-API-Chat"
      id = "912b7f58-a15e-57db-ae2a-5eb78179f535"
   strings:
      $a = "freeswitch.api" ascii
      $b = "xml_locate" ascii
      $c = "configuration" ascii
      $d = "/RPC2" ascii
   condition:
      filesize < 200KB and
      all of them
}
```

---

## Sigma Rules

### Detection Rules

#### FreeSWITCH Process Running a Data Return or Credential File Shell Command

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1059.004, T1003.008, T1005, T1048.003, T1095  
**ATT&CK Note:** The tag names the parent technique T1048; the case map holds T1048.003.  
**Confidence:** HIGH  
**False Positives:** A local dialplan or Lua script that deliberately calls netcat or reads an account file from the switch  
**Blind Spots:** Hits show a command started. Misses a route without a shell, a parent process not named freeswitch, and SIP-only output  
**Validation:** Fired on 3 of 440 traced events from the working form on our 1.11.2; a dialplan script and the nine other event sets must not fire  
**Deployment:** Linux process-creation events from the phone server  

```yaml
title: FreeSWITCH Process Running a Data Return or Credential File Shell Command
id: 93a39110-1a0f-47da-8076-dcd10f2d47a1
status: experimental
description: Detects a shell started by the FreeSWITCH process whose command line uses a shell network device, pipes to netcat or reads the system account files. This is what a command sent through the api chat proto looks like on the host, and it shows that a command did start.
references:
    - https://github.com/signalwire/freeswitch/security/advisories/GHSA-mg63-h38w-8p9p
author: The Hunters Ledger
date: 2026-12-24
modified: 2026-12-25
tags:
    - attack.execution
    - attack.t1059.004
    - attack.credential-access
    - attack.t1003.008
    - attack.exfiltration
    - attack.t1048
    - cve.2026-116779
    - detection.emerging-threats
    - stp.4
logsource:
    category: process_creation
    product: linux
detection:
    selection_parent:
        ParentImage|endswith: '/freeswitch'
        Image|endswith:
            - '/sh'
            - '/bash'
            - '/dash'
    selection_command:
        CommandLine|contains:
            - '/dev/udp/'
            - '/dev/tcp/'
            - '|nc '
            - '| nc '
            - '|ncat '
            - '| ncat '
            - '/etc/shadow'
            - '/etc/passwd'
            - 'tr "+/" "-_"'
    condition: all of selection_*
falsepositives:
    - A local dialplan or Lua script that deliberately calls netcat or reads an account file from the switch
level: high
```

#### FreeSWITCH Api Chat Protocol Request Processed

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190  
**ATT&CK Note:** Shows that a request was processed, not that a command succeeded. Public rules for this flaw exist (see the credit note in the summary); they were not compared line by line.  
**Confidence:** HIGH  
**False Positives:** A local dialplan, script or integration that sends chat messages to the api chat protocol on purpose  
**Blind Spots:** Some messages leave no log entry, so a missing entry proves nothing; stock 1.11.2 only; other versions and packages not tested  
**Validation:** Fired on the 13 matching lines of our 1.11.2 log; the 1.11.3 and event-socket logs must not fire  
**Deployment:** FreeSWITCH log file collected from the phone server  

```yaml
title: FreeSWITCH Api Chat Protocol Request Processed
id: f495d237-c528-44ae-91a9-320663f89692
status: experimental
description: >-
    Detects the FreeSWITCH log ERROR entry written after a chat message was handled by the api chat protocol. It shows that an api request was processed, not that a command succeeded.
    The entry spans several lines (command, addresses, output, ending); the match is on its first line only. Some messages leave no log entry, so a missing entry proves nothing.
    Tested only on a stock FreeSWITCH 1.11.2 source build.
references:
    - https://github.com/signalwire/freeswitch/security/advisories/GHSA-mg63-h38w-8p9p
author: The Hunters Ledger
date: 2026-12-24
tags:
    - attack.initial-access
    - attack.t1190
    - cve.2026-116779
    - detection.emerging-threats
    - stp.4
logsource:
    product: freeswitch
    definition: >-
        FreeSWITCH log file written by mod_logfile (freeswitch.log) with ERROR level kept. Group the lines of one entry at ingest, or the command on the following lines is stored apart from the matched line.
detection:
    keywords:
        - 'Chat proto [api]'
    condition: keywords
falsepositives:
    - A local dialplan, script or integration that sends chat messages to the api chat protocol on purpose
level: high
```

### Hunting Rules

#### Shell or Transfer Tool Started by the FreeSWITCH Process

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1059.004, T1033, T1082, T1005, T1560.001, T1105, T1552.001  
**Confidence:** MODERATE  
**False Positives:** Dialplan system actions and Lua scripts that send mail or fax, convert audio or call a web service  
**Blind Spots:** Dialplans and scripts that call a shell fire by design  
**Deployment:** Linux process-creation events from the phone server  

```yaml
title: Shell or Transfer Tool Started by the FreeSWITCH Process
id: 90132ceb-2489-4244-ba79-01bc8bfd1154
status: experimental
description: Detects the FreeSWITCH process starting a shell, a network or archive tool, or its own event socket client. Some installs do this on purpose, so compare against the dialplan and scripts of the host.
references:
    - https://github.com/signalwire/freeswitch/security/advisories/GHSA-mg63-h38w-8p9p
author: The Hunters Ledger
date: 2026-12-24
tags:
    - attack.execution
    - attack.t1059.004
    - cve.2026-116779
    - detection.emerging-threats
    - stp.4
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        ParentImage|endswith: '/freeswitch'
        Image|endswith:
            - '/sh'
            - '/bash'
            - '/dash'
            - '/nc'
            - '/ncat'
            - '/netcat'
            - '/curl'
            - '/wget'
            - '/tar'
            - '/base64'
            - '/fs_cli'
    condition: selection
falsepositives:
    - Dialplan system actions and Lua scripts that send mail or fax, convert audio or call a web service
level: medium
```

#### Files Written by FreeSWITCH Campaign Collection Scripts

**Tier:** Hunting  
**Robustness:** 1  
**ATT&CK Coverage:** T1074.001  
**ATT&CK Note:** The tag names T1560.001; the case map places these files under T1074.001.  
**Confidence:** MODERATE  
**False Positives:** Temporary files of the same short names made by local administration scripts  
**Blind Spots:** File names are trivial to change  
**Deployment:** Linux file-creation events from the phone server  

```yaml
title: Files Written by FreeSWITCH Campaign Collection Scripts
id: 674d18ec-b715-4b9a-ac10-d78457fcb66a
status: experimental
description: Detects creation of the helper, archive and call output files named in the scripts of one FreeSWITCH operator. The scripts were read, and no run of them on a server is shown.
references:
    - https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/
author: The Hunters Ledger
date: 2026-12-24
tags:
    - attack.collection
    - attack.t1560.001
    - detection.emerging-threats
    - stp.2
logsource:
    category: file_event
    product: linux
detection:
    selection_fixed:
        TargetFilename:
            - '/dev/shm/q.php'
            - '/tmp/q.php'
            - '/tmp/l.tgz'
    selection_calls:
        TargetFilename|startswith: '/tmp/x_'
        TargetFilename|endswith: '.txt'
    condition: 1 of selection_*
falsepositives:
    - Temporary files of the same short names made by local administration scripts
level: medium
```

#### FreeSWITCH Api Chat Protocol Request Refused

**Tier:** Hunting  
**Robustness:** 3  
**ATT&CK Coverage:** T1190  
**Confidence:** HIGH  
**False Positives:** A local integration that still sends api requests over SIP MESSAGE after the upgrade  
**Blind Spots:** 1.11.3 only. A blocked attempt; nothing ran  
**Deployment:** FreeSWITCH log file collected from the phone server  

```yaml
title: FreeSWITCH Api Chat Protocol Request Refused
id: 1ec4676d-3269-4f9c-9e5b-9a7781cf3ec7
status: experimental
description: >-
    Detects the FreeSWITCH log WARNING written when a SIP MESSAGE addressed to the api chat protocol is refused. It shows a blocked attempt, and the command in the line did not run.
    Tested only on a stock FreeSWITCH 1.11.3 source build.
references:
    - https://github.com/signalwire/freeswitch/security/advisories/GHSA-mg63-h38w-8p9p
author: The Hunters Ledger
date: 2026-12-24
tags:
    - attack.initial-access
    - attack.t1190
    - cve.2026-116779
    - detection.emerging-threats
    - stp.4
logsource:
    product: freeswitch
    definition: >-
        FreeSWITCH 1.11.3 log file written by mod_logfile (freeswitch.log) with WARNING level kept. The entry is one line.
detection:
    keywords:
        - "'api' chat proto"
    condition: keywords
falsepositives:
    - A local integration that still sends api requests over SIP MESSAGE after the upgrade
level: medium
```

#### FreeSWITCH Shell Reading Database Credentials or Running a Database Client

**Tier:** Hunting  
**Robustness:** 3  
**ATT&CK Coverage:** T1552.001, T1213.006  
**ATT&CK Note:** The tag names the parent technique T1213; the case map holds T1213.006.  
**Confidence:** MODERATE  
**False Positives:** A local dialplan or script that queries a database through a shell  
**Blind Spots:** A database client started without a shell; no client was installed in our lab, so only the shell was real  
**Deployment:** Linux process-creation events from the phone server  

```yaml
title: FreeSWITCH Shell Reading Database Credentials or Running a Database Client
id: 7c1b5a2e-3f0d-4a55-9a1e-6d0b8f3a2c41
status: experimental
description: >-
    Detects a shell started by the FreeSWITCH process that runs a database client or reads a database configuration. It shows that a command started, from the api chat proto, the event socket or a dialplan.
references:
    - https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/
author: The Hunters Ledger
date: 2026-12-25
tags:
    - attack.credential-access
    - attack.t1552.001
    - attack.collection
    - attack.t1213
    - detection.emerging-threats
    - stp.4
logsource:
    category: process_creation
    product: linux
detection:
    selection_parent:
        ParentImage|endswith: '/freeswitch'
    selection_command:
        CommandLine|contains:
            - 'PGPASSWORD='
            - 'MYSQL_PWD='
            - 'psql '
            - 'mysql '
            - '/etc/fusionpbx'
            - 'database.php'
    condition: all of selection_*
falsepositives:
    - A local dialplan or script that queries a database through a shell
level: medium
```

#### FreeSWITCH Event Socket Client Originate Command

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1496  
**Confidence:** LOW  
**False Positives:** Administrators and dialler integrations that place calls with fs_cli  
**Blind Spots:** Base event only: one originate is ordinary administration. Do not alert on it  
**Deployment:** Linux process-creation events from the phone server  

```yaml
title: FreeSWITCH Event Socket Client Originate Command
id: b0a6c1d4-58e2-4c7a-9a0e-1f9a4d2b7e11
status: experimental
name: freeswitch_fscli_originate
description: >-
    Base event for the correlation below. A single originate from fs_cli is ordinary administration.
references:
    - https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/
author: The Hunters Ledger
date: 2026-12-25
tags:
    - attack.impact
    - attack.t1496
    - detection.emerging-threats
    - stp.3
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|endswith: '/fs_cli'
        CommandLine|contains: 'originate '
    condition: selection
falsepositives:
    - Administrators and dialler integrations that place calls with fs_cli
level: informational
```

#### Many Outbound Calls Started From the FreeSWITCH Event Socket Client

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1496  
**Confidence:** MODERATE  
**False Positives:** A dialler or campaign system that drives FreeSWITCH through fs_cli  
**Blind Spots:** Counts bursts only; the count was made by our script, not a SIEM  
**Deployment:** Linux process-creation events from the phone server  

```yaml
title: Many Outbound Calls Started From the FreeSWITCH Event Socket Client
id: 2e8d9f60-1c3b-4b7e-8f52-9a7d0c4e6b22
status: experimental
description: >-
    Detects ten or more originate commands from fs_cli on one host within a minute, as a script that holds many calls open does. It shows calls were requested, not that they were answered or billed.
references:
    - https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/
author: The Hunters Ledger
date: 2026-12-25
tags:
    - attack.impact
    - attack.t1496
    - detection.emerging-threats
    - stp.3
correlation:
    type: event_count
    rules:
        - freeswitch_fscli_originate
    group-by:
        - ComputerName
    timespan: 1m
    condition:
        gte: 10
falsepositives:
    - A dialler or campaign system that drives FreeSWITCH through fs_cli
level: medium
```

#### FreeSWITCH Originate Held Open With Endless Playback

**Tier:** Hunting  
**Robustness:** 1  
**ATT&CK Coverage:** T1496  
**Confidence:** MODERATE  
**False Positives:** A local test or hold-music script built the same way  
**Blind Spots:** Keyed on the arguments of one script, which is not shown to have run  
**Deployment:** Linux process-creation events from the phone server  

```yaml
title: FreeSWITCH Originate Held Open With Endless Playback
id: 4a9e2f17-6b0c-4d38-a5c1-73e8b9d0f344
status: experimental
description: >-
    Detects an fs_cli originate that keeps the answered call open with endless playback and a delayed hangup, the shape of one bulk dialling script. A hit shows that a call was requested, not that it was answered.
references:
    - https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/
author: The Hunters Ledger
date: 2026-12-25
tags:
    - attack.impact
    - attack.t1496
    - detection.emerging-threats
    - stp.2
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|endswith: '/fs_cli'
        CommandLine|contains|all:
            - 'originate '
            - 'endless_playback'
            - 'sched_hangup'
    condition: selection
falsepositives:
    - A local test or hold-music script built the same way
level: medium
```

#### Command Output File Created in the Web Root

**Tier:** Hunting  
**Robustness:** 1  
**ATT&CK Coverage:** T1071.001  
**ATT&CK Note:** The tag names T1074.001; the case map places this behaviour under T1071.001.  
**Confidence:** MODERATE  
**False Positives:** A web application that writes short text files of these names  
**Blind Spots:** Two file-name shapes, easy to change; another web root  
**Deployment:** Linux file-creation events from the phone server  

```yaml
title: Command Output File Created in the Web Root
id: d51f0b83-9c2a-4e16-b7d4-0a6c8e1f5277
status: experimental
description: >-
    Detects a new text file in the web root with a name that FreePBX and Issabel attack tools use to read back command output. A hit is a sign that a command ran and wrote its output.
references:
    - https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/
author: The Hunters Ledger
date: 2026-12-25
tags:
    - attack.collection
    - attack.t1074.001
    - detection.emerging-threats
    - stp.2
logsource:
    category: file_event
    product: linux
detection:
    selection:
        TargetFilename|re: '^/var/www/html/(z[a-z0-9]{10}|cve(-[0-9]{4}-[0-9]{4,6})?)\.txt$'
    condition: selection
falsepositives:
    - A web application that writes short text files of these names
level: medium
```

#### FreeSWITCH Event Socket Connection Refused by Access List

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1078.001  
**ATT&CK Note:** The tag names T1133; the case map places event-socket access under T1078.001.  
**Confidence:** LOW  
**False Positives:** A monitoring host that is missing from the access list  
**Blind Spots:** Only a refused connection is logged. An accepted event-socket login leaves no line, so silence clears nobody  
**Deployment:** FreeSWITCH log file collected from the phone server  

```yaml
title: FreeSWITCH Event Socket Connection Refused by Access List
id: 8f3c6a9d-21e4-4b05-9c68-d4a7f0b2e955
status: experimental
description: >-
    Detects the log warning for an event socket client turned away by the access list. A blocked attempt; an accepted login leaves no log line.
references:
    - https://the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/
author: The Hunters Ledger
date: 2026-12-25
tags:
    - attack.initial-access
    - attack.persistence
    - attack.t1133
    - detection.emerging-threats
    - stp.4
logsource:
    product: freeswitch
    definition: >-
        FreeSWITCH log file written by mod_logfile (freeswitch.log) with WARNING level kept.
detection:
    keywords:
        '|all':
            - 'mod_event_socket'
            - 'Rejected by acl'
    condition: keywords
falsepositives:
    - A monitoring host that is missing from the access list
level: low
```

---

## Suricata Signatures

### Detection Rules

#### FreeSWITCH api chat message over UDP (sid 1000001)

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190, T1595.002  
**ATT&CK Note:** Public rules for this flaw exist (see the credit note in the summary); they were not compared line by line.  
**Confidence:** HIGH  
**False Positives:** An integration that sends SIP messages to the api chat protocol on purpose (rare); scanners and authorised tests  
**Blind Spots:** Silent over TLS or WebSocket; a hit is an attempt and does not show that a command ran  
**Validation:** Fired on every api+ frame of our own lab captures; the 44 ordinary-traffic cases, and a message whose text or name only resembles the form, must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert udp any any -> $HOME_NET any (msg:"THL DETECT FreeSWITCH-API-Chat SIP MESSAGE over UDP To user selects the api chat proto (CVE-2026-116779 attempt)"; flow:to_server; content:"MESSAGE "; content:"sip"; nocase; pcre:"/\n(?:To|t)[ \t]*:[^\r\n]{0,200}?sips?:(?:a|%[46]1)(?:p|%[57]0)(?:i|%[46]9)(?:\+|%2b)/i"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-admin; sid:1000001; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-24;)
```

#### FreeSWITCH api chat message over TCP (sid 1000008)

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190, T1595.002  
**ATT&CK Note:** Public rules for this flaw exist (see the credit note in the summary); they were not compared line by line.  
**Confidence:** HIGH  
**False Positives:** An integration that sends SIP messages to the api chat protocol on purpose (rare); scanners and authorised tests  
**Blind Spots:** Silent over TLS or WebSocket; a hit is an attempt and does not show that a command ran  
**Validation:** Fired on every api+ frame of our own lab captures; the 44 ordinary-traffic cases, and a message whose text or name only resembles the form, must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert tcp any any -> $HOME_NET any (msg:"THL DETECT FreeSWITCH-API-Chat SIP MESSAGE over TCP To user selects the api chat proto (CVE-2026-116779 attempt)"; flow:established,to_server; content:"MESSAGE "; content:"sip"; nocase; pcre:"/\n(?:To|t)[ \t]*:[^\r\n]{0,200}?sips?:(?:a|%[46]1)(?:p|%[57]0)(?:i|%[46]9)(?:\+|%2b)/i"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-admin; sid:1000008; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-24;)
```

#### FreeSWITCH api chat message with a login over UDP (sid 1000010)

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190, T1595.002  
**ATT&CK Note:** Public rules for this flaw exist (see the credit note in the summary); they were not compared line by line.  
**Confidence:** HIGH  
**False Positives:** An integration that sends SIP messages to the api chat protocol on purpose (rare); scanners and authorised tests  
**Blind Spots:** Silent over TLS or WebSocket; a hit is an attempt and does not show that a command ran. On our stock 1.11.2 build a correct login did not stop the flaw, so do not discount these hits  
**Validation:** Fired on 25 of 25 lab frames that carried a login, per version; lab frames without a login must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert udp any any -> $HOME_NET any (msg:"THL DETECT FreeSWITCH-API-Chat SIP MESSAGE to the api chat proto carrying a login over UDP (attempt)"; flow:to_server; content:"MESSAGE "; content:"Authorization"; nocase; content:"sip"; nocase; pcre:"/\n(?:To|t)[ \t]*:[^\r\n]{0,200}?sips?:(?:a|%[46]1)(?:p|%[57]0)(?:i|%[46]9)(?:\+|%2b)/i"; pcre:"/\n(?:Proxy-)?Authorization[ \t]*:[ \t]*Digest /i"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-admin; sid:1000010; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### FreeSWITCH api chat message with a login over TCP (sid 1000011)

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190, T1595.002  
**ATT&CK Note:** Public rules for this flaw exist (see the credit note in the summary); they were not compared line by line.  
**Confidence:** HIGH  
**False Positives:** An integration that sends SIP messages to the api chat protocol on purpose (rare); scanners and authorised tests  
**Blind Spots:** Silent over TLS or WebSocket; a hit is an attempt and does not show that a command ran. On our stock 1.11.2 build a correct login did not stop the flaw, so do not discount these hits  
**Validation:** Fired on the lab frames that carried a login; lab frames without a login must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert tcp any any -> $HOME_NET any (msg:"THL DETECT FreeSWITCH-API-Chat SIP MESSAGE to the api chat proto carrying a login over TCP (attempt)"; flow:established,to_server; content:"MESSAGE "; content:"Authorization"; nocase; content:"sip"; nocase; pcre:"/\n(?:To|t)[ \t]*:[^\r\n]{0,200}?sips?:(?:a|%[46]1)(?:p|%[57]0)(?:i|%[46]9)(?:\+|%2b)/i"; pcre:"/\n(?:Proxy-)?Authorization[ \t]*:[ \t]*Digest /i"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-admin; sid:1000011; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### Event socket login with the default password from outside (sid 1000012)

**Tier:** Detection  
**Robustness:** 2  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1078.001  
**ATT&CK Note:** The default password problem is public as CVE-2019-19492. This rule is not specific to that version range.  
**Confidence:** HIGH  
**False Positives:** A monitoring or dialling client outside HOME_NET that still uses the shipped password  
**Blind Spots:** A login with any other password (sid 1000007 still sees the attempt); event socket on another port; IPv6 not tested  
**Validation:** Fired on a real default login against our own 1.11.2; a real wrong password must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert tcp $EXTERNAL_NET any -> $HOME_NET 8021 (msg:"THL DETECT FreeSWITCH-API-Chat Event socket login with the default password from outside (attempt)"; flow:established,to_server; content:"auth ClueCon"; depth:12; threshold:type limit, track by_src, count 1, seconds 3600; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-admin; sid:1000012; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### Event socket accepted a login from outside (sid 1000013)

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1078.001  
**Confidence:** HIGH  
**False Positives:** Any legitimate remote event-socket client outside HOME_NET  
**Blind Spots:** Needs HOME_NET and EXTERNAL_NET set apart. Shows a login accepted, not that a command ran. The server writes no log line for it  
**Validation:** Fired on real accepted logins against our own 1.11.2; a refused login and an inside login must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert tcp $HOME_NET 8021 -> $EXTERNAL_NET any (msg:"THL DETECT FreeSWITCH-API-Chat Event socket accepted a login from outside (access shown)"; flow:established,to_client; content:"Reply-Text|3a 20|+OK accepted"; threshold:type limit, track by_dst, count 1, seconds 3600; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:successful-admin; sid:1000013; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### Event socket system command from outside (sid 1000014)

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1059.004  
**Confidence:** HIGH  
**False Positives:** A remote integration that runs host commands through the event socket  
**Blind Spots:** An attempt unless sid 1000013 also fires; event socket on another port  
**Validation:** Fired on real `api` and `bgapi` system requests in our lab; a real `api status` must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert tcp $EXTERNAL_NET any -> $HOME_NET 8021 (msg:"THL DETECT FreeSWITCH-API-Chat Event socket api system command from outside (attempt)"; flow:established,to_server; content:"api "; content:"system "; pcre:"/(?:^|\n)(?:bg)?api system /"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-admin; sid:1000014; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### XML-RPC configuration read from outside (sid 1000015)

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1078.001, T1552.001  
**ATT&CK Note:** Snort rule 1-53469 already covers the XML-RPC default login; this rule looks at the configuration request.  
**Confidence:** HIGH  
**False Positives:** A remote management tool that reads the whole configuration over XML-RPC  
**Blind Spots:** Silent over TLS or WebSocket; an attempt, the reply is not checked  
**Validation:** Fired on a real configuration read in our lab; a real `status` call must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"THL DETECT FreeSWITCH-API-Chat XML-RPC configuration read from outside (attempt)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/RPC2"; startswith; http.request_body; content:"xml_locate"; content:"configuration"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-recon; sid:1000015; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### FreePBX UCP socket carries an injected manager action (sid 1000017)

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190  
**ATT&CK Note:** Public advisory for this route: CVE-2026-73665.  
**Confidence:** MODERATE  
**False Positives:** None known in ordinary UCP use  
**Blind Spots:** Tested on built captures only: no such product was in our lab; not visible on the TLS socket (port 8003)  
**Validation:** Fired on two built message forms; an ordinary conference mute and a namespace join must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"THL DETECT FreeSWITCH-API-Chat FreePBX UCP socket carries an injected manager action (attempt)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/socket.io/"; http.request_body; content:"42/conferences,"; content:"|5c|r|5c|n"; pcre:"/\\r\\n\s*Action\s*:/i"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:web-application-attack; sid:1000017; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### FreePBX UCP login with the template account from outside (sid 1000018)

**Tier:** Detection  
**Robustness:** 2  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1078.001  
**ATT&CK Note:** Public advisory for this account: CVE-2026-46376.  
**Confidence:** MODERATE  
**False Positives:** Endpoint-module templating done from outside HOME_NET  
**Blind Spots:** Tested on built captures only: no such product was in our lab; Silent over TLS or WebSocket. The returned files show no such login accepted  
**Validation:** Fired on built index and ajax logins; a login with an ordinary user name must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"THL DETECT FreeSWITCH-API-Chat FreePBX UCP login with the template account from outside (attempt)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/ucp/"; http.request_body; content:"FreePBXUCPTemplateCreator"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-admin; sid:1000018; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### FreePBX endpoint module SQL injection (sid 1000019)

**Tier:** Detection  
**Robustness:** 2  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190  
**Confidence:** MODERATE  
**False Positives:** A brand value that really contains an apostrophe  
**Blind Spots:** Tested on built captures only: no such product was in our lab; Silent over TLS or WebSocket. No saved result shows it working  
**Validation:** Fired on a built request; an ordinary model request must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"THL DETECT FreeSWITCH-API-Chat FreePBX endpoint module SQL injection in brand parameter (attempt)"; flow:established,to_server; http.uri; content:"/admin/ajax.php"; content:"endpoint"; nocase; content:"command=model"; pcre:"/[?&]brand=[^&]*(?:\x27|%27)/i"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:web-application-attack; sid:1000019; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### Issabel pbxapi originate with the System application (sid 1000020)

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1190, T1606  
**ATT&CK Note:** Public advisory for this route: CVE-2026-89026.  
**Confidence:** MODERATE  
**False Positives:** None known: ordinary click-to-dial does not name the System application  
**Blind Spots:** Tested on built captures only: no such product was in our lab; Silent over TLS or WebSocket. No server is shown to have run such a command  
**Validation:** Fired on a built request; a manager status call and an originate to an extension must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"THL DETECT FreeSWITCH-API-Chat Issabel pbxapi originate with the System application (attempt)"; flow:established,to_server; http.uri; content:"/pbxapi/"; content:"manager/originate"; content:"application=system"; nocase; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:web-application-attack; sid:1000020; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### Event socket hang up all calls from outside (sid 1000025)

**Tier:** Detection  
**Robustness:** 3  
**Upstream Coverage:** NOT CHECKED  
**ATT&CK Coverage:** T1499  
**Confidence:** MODERATE  
**False Positives:** Remote maintenance or drain by an administrator outside HOME_NET: it looks identical, and should be rare and known  
**Blind Spots:** Does not see a command run on the server itself; the route of the hang-up-all in this case cannot be told. A hang-up narrowed by a channel variable does not fire  
**Validation:** Fired on three real forms in our lab; a filtered hang-up, `status` and a wrong password must not fire  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert tcp $EXTERNAL_NET any -> $HOME_NET 8021 (msg:"THL DETECT FreeSWITCH-API-Chat Event socket hang up all calls command from outside (attempt)"; flow:established,to_server; content:"hupall"; nocase; pcre:"/(?:^|\n)(?:bg)?api[ \t]+(?:fsctl[ \t]+)?hupall(?:[ \t]+[A-Za-z_]+)?[ \t]*\r?\n/i"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-dos; sid:1000025; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

### Hunting Rules

#### FreeSWITCH switch-control command by SIP message over UDP (sid 1000002)

**Tier:** Hunting  
**Robustness:** 3  
**ATT&CK Coverage:** T1489  
**Confidence:** MODERATE  
**False Positives:** An integration that sends SIP messages to the api chat protocol on purpose (rare); scanners and authorised tests  
**Blind Spots:** Covers all switch-control commands, stop included, and the doubled form that stopped nothing on our 1.11.2. An attempt only  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert udp any any -> $HOME_NET any (msg:"THL HUNT FreeSWITCH-API-Chat SIP MESSAGE over UDP asks for an fsctl switch control command (includes shutdown, attempt only)"; flow:to_server; content:"MESSAGE "; content:"fsctl"; nocase; pcre:"/\n(?:To|t)[ \t]*:[^\r\n]{0,200}?sips?:(?:a|%[46]1)(?:p|%[57]0)(?:i|%[46]9)(?:\+|%2b)(?:api(?:%20|\+|%2b))?fsctl(?:%20|\+|%2b|@)/i"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-dos; sid:1000002; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-24;)
```

#### FreeSWITCH switch-control command by SIP message over TCP (sid 1000009)

**Tier:** Hunting  
**Robustness:** 3  
**ATT&CK Coverage:** T1489  
**Confidence:** MODERATE  
**False Positives:** An integration that sends SIP messages to the api chat protocol on purpose (rare); scanners and authorised tests  
**Blind Spots:** Covers all switch-control commands, stop included, and the doubled form that stopped nothing on our 1.11.2. An attempt only  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert tcp any any -> $HOME_NET any (msg:"THL HUNT FreeSWITCH-API-Chat SIP MESSAGE over TCP asks for an fsctl switch control command (includes shutdown, attempt only)"; flow:established,to_server; content:"MESSAGE "; content:"fsctl"; nocase; pcre:"/\n(?:To|t)[ \t]*:[^\r\n]{0,200}?sips?:(?:a|%[46]1)(?:p|%[57]0)(?:i|%[46]9)(?:\+|%2b)(?:api(?:%20|\+|%2b))?fsctl(?:%20|\+|%2b|@)/i"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-dos; sid:1000009; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-24;)
```

#### Many SIP REGISTER requests from one source (sid 1000003)

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1110.001, T1110.003  
**Confidence:** LOW  
**False Positives:** A carrier, a NAT with many phones, or a phone with a wrong password; tune the count  
**Blind Spots:** Counts bursts from one source only  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert sip any any -> $HOME_NET any (msg:"THL HUNT FreeSWITCH-API-Chat Many SIP REGISTER from one source (password guessing)"; flow:to_server; sip.method; content:"REGISTER"; threshold:type both, track by_src, count 30, seconds 60; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-recon; sid:1000003; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-24;)
```

#### SIP User-Agent fsauto/3 (sid 1000004)

**Tier:** Hunting  
**Robustness:** 1  
**ATT&CK Coverage:** T1110.001  
**Confidence:** HIGH  
**False Positives:** None known  
**Blind Spots:** One constant string: gone as soon as the tool is edited  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert sip any any -> $HOME_NET any (msg:"THL HUNT FreeSWITCH-API-Chat SIP User-Agent fsauto/3 (guessing and takeover tool)"; flow:to_server; sip.user_agent; content:"fsauto/3"; startswith; threshold:type limit, track by_src, count 1, seconds 3600; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:trojan-activity; sid:1000004; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-24;)
```

#### HTTP User-Agent fsauto/3 (sid 1000005)

**Tier:** Hunting  
**Robustness:** 1  
**ATT&CK Coverage:** T1110.001  
**Confidence:** HIGH  
**False Positives:** None known  
**Blind Spots:** One constant string: gone as soon as the tool is edited  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http any any -> $HOME_NET any (msg:"THL HUNT FreeSWITCH-API-Chat HTTP User-Agent fsauto/3 (XML-RPC and webapi guessing)"; flow:established,to_server; http.user_agent; content:"fsauto/3"; startswith; threshold:type limit, track by_src, count 1, seconds 3600; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:web-application-attack; sid:1000005; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-24;)
```

#### Upload by curl to a /TOK/ path (sid 1000006)

**Tier:** Hunting  
**Robustness:** 1  
**ATT&CK Coverage:** T1048.003, T1030  
**Confidence:** MODERATE  
**False Positives:** A web service that really uses a /TOK/ path  
**Blind Spots:** One path literal; no run of the script is shown  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"THL HUNT FreeSWITCH-API-Chat curl POST to a /TOK/ path (file upload used by a collection script)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/TOK/"; startswith; http.user_agent; content:"curl/"; startswith; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:trojan-activity; sid:1000006; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-24;)
```

#### Event socket login attempt from an external address (sid 1000007)

**Tier:** Hunting  
**Robustness:** 3  
**ATT&CK Coverage:** T1078.001  
**Confidence:** MODERATE  
**False Positives:** Remote administration, click-to-dial and dialler integrations  
**Blind Spots:** Shows an attempt with any password, not that it was accepted  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert tcp $EXTERNAL_NET any -> $HOME_NET 8021 (msg:"THL HUNT FreeSWITCH-API-Chat Event socket login attempt from an external address"; flow:established,to_server; content:"auth "; depth:5; threshold:type limit, track by_src, count 1, seconds 3600; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-admin; sid:1000007; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-24;)
```

#### Many XML-RPC login tries from one source (sid 1000016)

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1110.001  
**Confidence:** LOW  
**False Positives:** Integrations that poll or retry  
**Blind Spots:** Counts bursts only; other web paths  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"THL HUNT FreeSWITCH-API-Chat Many XML-RPC login tries from one source"; flow:established,to_server; http.uri; content:"/api/version"; startswith; http.header_names; content:"|0d 0a|Authorization|0d 0a|"; threshold:type both, track by_src, count 8, seconds 60; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-recon; sid:1000016; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### Request for a command output file in the web root (sid 1000021)

**Tier:** Hunting  
**Robustness:** 1  
**ATT&CK Coverage:** T1071.001  
**Confidence:** LOW  
**False Positives:** Short text files with the same names; crawlers  
**Blind Spots:** Tested on built captures only: no such product was in our lab. The names are easy to change; a 200 answer is the stronger sign  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"THL HUNT FreeSWITCH-API-Chat Request for a command output file in the web root"; flow:established,to_server; http.method; content:"GET"; http.uri; content:".txt"; endswith; pcre:"/^\/(?:z[a-z0-9]{10}|cve(?:-\d{4}-\d{4,6})?)\.txt$/"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:web-application-attack; sid:1000021; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### Command output sent out as a base64 URL path (sid 1000022)

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1071.001, T1132.001, T1048.003  
**Confidence:** MODERATE  
**False Positives:** Update or licence checks that call an address by number with a random path  
**Blind Spots:** Tested on built captures only: no such product was in our lab. Misses returns under 7 characters, returns without a capital letter, and a receiver given by name  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"THL HUNT FreeSWITCH-API-Chat Command output sent out as a base64 URL path by curl or wget"; flow:established,to_server; http.method; content:"GET"; http.user_agent; pcre:"/^(?:curl\/|Wget)/"; http.host; pcre:"/^\d{1,3}(?:\.\d{1,3}){3}$/"; http.uri; pcre:"/^\/[a-z]{10}\/(?:\d{1,4}\/)?(?=[A-Za-z0-9_\-]*[A-Z])[A-Za-z0-9_\-]{7,}={0,2}$/"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:trojan-activity; sid:1000022; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### Command output sent out as a header-less GET (sid 1000023)

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1071.001  
**Confidence:** MODERATE  
**False Positives:** Simple health checks and embedded clients  
**Blind Spots:** Tested on built captures only: no such product was in our lab. The only rule for returns without HTTP headers  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"THL HUNT FreeSWITCH-API-Chat Command output sent out as a header-less GET"; flow:established,to_server; content:"GET /"; depth:5; content:" HTTP/1.0|0d 0a 0d 0a|"; pcre:"/^GET \/[a-z]{10}\/(?:\d{1,4}\/)?[A-Za-z0-9_\-]{4,}={0,2} HTTP\/1\.0\r\n\r\n$/"; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:trojan-activity; sid:1000023; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### Event socket originate command from outside (sid 1000024)

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1496  
**Confidence:** LOW  
**False Positives:** Click-to-dial, dialler or remote client outside HOME_NET: it looks identical  
**Blind Spots:** Does not see a call started on the server itself, which is the route seen for a call request in this case  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert tcp $EXTERNAL_NET any -> $HOME_NET 8021 (msg:"THL HUNT FreeSWITCH-API-Chat Event socket originate command from outside (call start attempt)"; flow:established,to_server; content:"originate"; nocase; pcre:"/(?:^|\n)(?:bg)?api[ \t]+originate[ \t]/i"; threshold:type limit, track by_src, count 1, seconds 3600; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-admin; sid:1000024; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

#### XML-RPC originate or hang-up-all from outside (sid 1000026)

**Tier:** Hunting  
**Robustness:** 2  
**ATT&CK Coverage:** T1496, T1499  
**Confidence:** LOW  
**False Positives:** A dialling integration over XML-RPC; it also fires on a wrong login  
**Blind Spots:** Does not match the /webapi/, /api/ or /txtapi/ URL forms, nor a command run on the server itself  
**Deployment:** Network sensor in front of the phone server, HOME_NET set to your own ranges  

```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"THL HUNT FreeSWITCH-API-Chat XML-RPC originate or hupall from outside (call start or hang up, attempt)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/RPC2"; startswith; http.request_body; content:"freeswitch.api"; pcre:"/<params>\s*<param>\s*<value>\s*(?:<string>)?\s*(?:originate|hupall|fsctl\s*(?:<\/string>)?\s*<\/value>.{0,80}?<value>\s*(?:<string>)?\s*hupall)\s*</is"; threshold:type limit, track by_src, count 1, seconds 3600; reference:url,the-hunters-ledger.com/hunting-detections/freeswitch-api-chat-detections/; classtype:attempted-admin; sid:1000026; rev:1; metadata:author The_Hunters_Ledger, date 2026-12-25;)
```

---

## Coverage Gaps

- **TLS and WebSocket:** no network rule sees the same requests over either. The FreePBX socket on port 8003 is TLS.
- **Commands run on the server itself:** sids 1000024 to 1000026 see a call start or a hang-up-all sent from outside. A call request in this case went through the flaw and ran on the server, which they do not see. The route of the hang-up-all cannot be told, and no host rule covers it.
- **Other call commands:** the `/webapi/`, `/api/` and `/txtapi/` URL forms, `sched_api`, `sendmsg` and hanging up calls one by one are not covered. The first two URL forms worked in our lab.
- **Event socket:** an accepted login leaves no line in the FreeSWITCH log, so an empty log clears nobody. The rules look at port 8021 only.
- **Other command routes:** Lua and other routes that start no shell are not covered. The process rules need a parent process named `freeswitch`.
- **Built captures only:** sids 1000017 to 1000023 were never tested against a real FreePBX, Issabel or return-path session.
- **Event shapes:** the Sigma rules were tested on strace events and server logs. Sysmon and auditd field shapes, and the correlation in a SIEM, are NOT CHECKED.
- **Guessing and dialling rules** count bursts only.
- **ASTPP admin password overwrite:** no rule. The script is held, no sign shows it ran, and no log of it is available.
- **Versions:** tests used our own stock 1.11.2 and 1.11.3 builds. Older versions and packaged products are NOT CHECKED.
- **False-alarm rates** on busy phone servers are NOT CHECKED.

---

## License

Detection rules are licensed under **Creative Commons Attribution 4.0 International (CC BY 4.0)**.
Free to use, including commercially, with attribution to The Hunters Ledger.
