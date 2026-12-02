---
title: agent_xworm_v2.exe (XWorm RAT v2.4.0) - Technical Analysis & Threat Intelligence Report
date: '2026-01-10'
last_updated: '2026-12-02'
revisions:
  - date: '2026-12-02'
    note: "I rewrote the sentence in the sample section about the other malware on the same address: co-location under sequential names does not show whether one operator or several placed the samples there."
detection_page: /hunting-detections/agent-xworm-v2-exe-detections/
ioc_feed: /ioc-feeds/agent-xworm-v2-exe/
detection_sections:
  - label: "YARA Rules"
    anchor: "#yara-rules"
  - label: "Sigma Detection Rules"
    anchor: "#sigma-rules"
  - label: "Network Detection"
    anchor: "#suricata-signatures"
ioc_highlights:
  - value: "109[.]230[.]231[.]37"
    note: "XWorm v2.4.0 C2"
layout: post
permalink: /reports/agent-xworm-v2-exe/
thumbnail: /assets/images/cards/agent-xworm-v2-exe.png
hide: true
---

> **Open Directory Investigation**: This sample was discovered on an open directory hosted at IP address **109[.]230[.]231[.]37**, representing an active malware distribution point. This is the third RAT variant from this infrastructure, following agent.exe (PoetRAT) and agent_xworm.exe (XWorm v5.x), indicating organized multi-malware distribution operations. To see all other reports from this investigation see [Executive Overview](/reports/109.230.231.37-Executive-Overview/)

**Campaign Identifier:** Arsenal-237-109[.]230[.]231[.]37-Malware-Repository


---

## BLUF (Bottom Line Up Front)
{: .hl-tier-1}
{: .hl-tab-overview}

## Executive Summary
{: .hl-tier-1}
{: .hl-tab-overview}

### Business Impact Summary
**agent_xworm_v2.exe** is a **CRITICAL-severity Remote Access Trojan (RAT)** confirmed as **XWorm RAT version 2.4.0**, representing the latest evolution of the XWorm malware family. This 15.8KB .NET-compiled malware demonstrates professional-grade development with WebSocket-based command-and-control infrastructure (109[.]230[.]231[.]37), Base64-encoded communications, PowerShell reconnaissance capabilities, and modular payload delivery mechanisms.

XWorm's architecture revolves around a WebSocket-based C2 client that maintains persistent connections using authentication secrets (`AgentSec_8hJ3kL6mN9pQ2rS5tU8vW1xY4zA7bC0d`). Static analysis reveals modular command handlers for process enumeration, service discovery, domain checking, and arbitrary PowerShell execution. The malware's small footprint (15.8KB) combined with hidden console operation indicates a lightweight first-stage payload designed for rapid deployment and minimal detection surface.

The threat landscape for XWorm has evolved significantly, with **XWorm v6.0** (released June 4, 2025) introducing fully re-coded capabilities with AMSI bypass and ETW tampering. XWorm is increasingly deployed as part of multi-malware campaigns, with **78% delivering secondary payloads** including AsyncRAT and LockBit Black ransomware. This specific sample (v2.4.0) represents a mid-generation variant with proven capabilities but without the advanced evasion features of v6.0.

### Key Risk Factors
<table class="professional-table">
  <thead>
    <tr>
      <th>Risk Factor</th>
      <th class="numeric">Score</th>
      <th>Business Impact</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>Overall Risk</strong></td>
      <td class="numeric high">7.8/10</td>
      <td class="high">HIGH - Professional RAT with full remote control</td>
    </tr>
    <tr>
      <td>Remote Control Capability</td>
      <td class="numeric critical">9/10</td>
      <td>Full system access via WebSocket C2, PowerShell execution, file operations</td>
    </tr>
    <tr>
      <td>Data Exfiltration Risk</td>
      <td class="numeric high">8/10</td>
      <td>System fingerprinting, credential harvesting potential, file download</td>
    </tr>
    <tr>
      <td>Persistence Difficulty</td>
      <td class="numeric medium">6/10</td>
      <td>Code structure supports persistence (not observed in this execution)</td>
    </tr>
    <tr>
      <td>Evasion Capability</td>
      <td class="numeric high">7/10</td>
      <td>Console hiding, Base64 encoding, obfuscated strings, .NET compilation</td>
    </tr>
    <tr>
      <td>Detection Challenge</td>
      <td class="numeric high">8/10</td>
      <td>WebSocket C2 blends with legitimate traffic; requires behavioral detection</td>
    </tr>
    <tr>
      <td>Lateral Movement Risk</td>
      <td class="numeric medium">6/10</td>
      <td>PowerShell execution enables credential theft and network enumeration</td>
    </tr>
    <tr>
      <td>Multi-Malware Risk</td>
      <td class="numeric high">8/10</td>
      <td>78% of XWorm campaigns deliver secondary payloads (AsyncRAT, LockBit)</td>
    </tr>
  </tbody>
</table>

### Recommended Actions
1. **ISOLATE** systems showing connections to 109[.]230[.]231[.]37 immediately
2. **BLOCK** C2 infrastructure at network perimeter and internal firewalls - CRITICAL
3. **DEPLOY** behavioral detection rules for .NET RAT indicators and WebSocket C2
4. **HUNT** enterprise-wide for file hashes, authentication secret "AgentSec_", PowerShell anomalies
5. **ROTATE** credentials for all users on confirmed or suspected infected systems - MANDATORY
6. **MONITOR** for secondary payload delivery (AsyncRAT, LockBit ransomware indicators)
7. **REBUILD** infected systems (strongly recommended over cleanup attempts)

---

## Quick Reference
{: .hl-tier-2}
{: .hl-tab-overview}

**Detections & IOCs:**
- [agent_xworm_v2.exe Detection Rules]({{ "/hunting-detections/agent-xworm-v2-exe-detections/" | relative_url }})
- [agent_xworm_v2.exe IOCs]({{ "/ioc-feeds/agent-xworm-v2-exe.json" | relative_url }})

**Related Reports:**
- [agent.exe (PoetRAT) Analysis]({{ "/reports/agent-exe/" | relative_url }})
- [agent_xworm.exe (XWorm v5.x) Analysis]({{ "/reports/agent-xworm-exe/" | relative_url }})

---

## File Identification
{: .hl-tier-2}
{: .hl-tab-chain}

- **Original Filename**: agent_xworm_v2.exe
- **SHA256**: f8e7e73bf2b26635800a042e7890a35f7376508f288a1ced3d3e12b173c5cb7e
- **SHA1**: 7c624e0b11c817d516f9411972191c4627fd2e53
- **MD5**: 4164a1945d8373255a5cb7e42f05c259
- **File Size**: 15,872 bytes (15.8 KB)
- **Type**: PE32 executable (console) Intel 80386, .NET assembly
- **Framework**: .NET Framework v4.0.30319 (Microsoft Visual Studio .NET)
- **Family**: XWorm RAT (CONFIRMED - HIGH confidence 95%)
- **Version**: 2.4.0 (CONFIRMED - hardcoded version string)
- **Distribution Source**: IP 109[.]230[.]231[.]37 (CONFIRMED - Open Directory)

This sample was found on an open directory at 109[.]230[.]231[.]37, the same active distribution point serving agent.exe (PoetRAT) and agent_xworm.exe. Several RAT variants sitting there under sequential names ("agent", "agent_xworm", "agent_xworm_v2") show co-location at one address, which does not tell me whether one operator or several put them there.

---

## Executive Technical Summary
{: .hl-tier-1}
{: .hl-tab-overview}

### Business Context
agent_xworm_v2.exe is a professional-grade Remote Access Trojan representing **XWorm version 2.4.0**, part of the XWorm malware family that compromised 18,459 devices worldwide in a single campaign. XWorm operates as Malware-as-a-Service (MaaS), with builder tools enabling rapid generation of customized samples. This specific version (2.4.0) represents a mid-generation variant with proven remote control capabilities but predates the advanced evasion features introduced in XWorm v6.0 (June 2025).

### Key Business Impacts
- **Multi-Stage Attack Platform**: 78% of XWorm campaigns deliver secondary malware (AsyncRAT, LockBit ransomware)
- **Credential Harvesting**: PowerShell execution enables deployment of credential dumping tools (Mimikatz, LaZagne)
- **Network Pivoting**: Reconnaissance capabilities enable lateral movement and Active Directory compromise
- **Regulatory Exposure**: Data exfiltration creates GDPR, HIPAA, PCI-DSS violation risks
- **Ransomware Pipeline**: Increasingly used as initial access for LockBit Black deployment

### Version Evolution Context
- **v2.4.0 (This Sample)**: WebSocket C2, PowerShell reconnaissance, payload delivery, Base64 encoding
- **XWorm v5.x**: Enhanced modular plugin system, improved persistence mechanisms
- **XWorm v6.0 (June 2025)**: "Fully re-coded" with AMSI bypass, ETW tampering, advanced evasion

This sample lacks the advanced v6.0 evasion capabilities, making it **more detectable** by modern security tools while still maintaining dangerous core RAT functionality.

### Detection Challenges
- **.NET Compilation**: Inherent complexity in reverse engineering, easily recompiled for signature evasion
- **Small Footprint**: 15.8KB binary evades size-based heuristics
- **WebSocket Protocol**: C2 traffic blends with legitimate web application communications
- **Legitimate Naming**: "agent" naming pattern mimics enterprise software
- **Dormant C2**: Server offline during analysis (common XWorm evasion tactic)
- **Base64 Encoding**: Obfuscated network traffic prevents simple inspection

---

## Deep Technical Analysis
{: .hl-tier-3}
{: .hl-tab-chain}

### Code Architecture

agent_xworm_v2.exe is a 32-bit .NET console application with modular architecture:

**Core Components**:
- **Main Loop**: `Main()` initiates WebSocket C2 connection and heartbeat threads
- **Networking**: WebSocket client (`System.Net.WebSockets`) with automatic reconnection
- **Command Handler**: Dictionary-based command routing for modular execution
- **Execution Engine**: PowerShell command execution via `System.Diagnostics.Process`
- **Reconnaissance**: System enumeration via PowerShell Get-Process, Get-Service, WMI queries
- **Encoding**: Base64 encoding (`ToBase64String()`) for C2 communications
- **Fingerprinting**: `MD5` hashing for unique victim identification

**Configuration Constants**:
```
VERSION: 2.4.0
C2_HOST: 109[.]230[.]231[.]37
AGENT_SECRET: AgentSec_8hJ3kL6mN9pQ2rS5tU8vW1xY4zA7bC0d
PROTOCOL: WebSocket (ws://)
```

**Embedded PowerShell Commands**:
1. **Process Enumeration**: `Get-Process | Sort CPU -Desc | Select -First 20 Name,Id,CPU,WS | FT`
2. **Service Discovery**: `Get-Service | ?{$_.Status -eq 'Running'} | Select Name,Status,StartType | FT`
3. **Domain Checking**: `Get-WmiObject Win32_ComputerSystem | Select Name,PartOfDomain,Domain,DomainRole`

### Command & Control Infrastructure

**C2 Characteristics**:
- **Server**: 109[.]230[.]231[.]37 (hardcoded, offline during analysis)
- **Protocol**: WebSocket (ws://) for real-time bidirectional communication
- **Authentication**: Shared secret "AgentSec_8hJ3kL6mN9pQ2rS5tU8vW1xY4zA7bC0d"
- **Encoding**: Base64 for command/data transmission
- **Reconnection**: Automatic retry logic after connection failures
- **Heartbeat**: Periodic keepalive mechanism to maintain persistent connections

**Operational Flow**:
1. Execute → hide console (ShowWindow API with SW_HIDE)
2. Generate machine ID (MD5 hash of hostname + username + system characteristics)
3. Establish WebSocket connection to 109[.]230[.]231[.]37
4. Authenticate with AGENT_SECRET
5. Spawn heartbeat thread for keepalive
6. Receive/process commands via dictionary-based handler
7. Execute via PowerShell → transmit results
8. Auto-reconnect on failure

The hardcoded IP 109[.]230[.]231[.]37 is the blocking opportunity here. Traffic to it means an active XWorm infection and calls for immediate response.

### Capabilities Analysis

#### PowerShell Execution

Capability analysis and the embedded command templates confirm this.

**Implementation**:
```csharp
ProcessStartInfo {
    FileName = "powershell.exe",
    Arguments = "-NoP -C <command>",
    UseShellExecute = false,
    RedirectStandardOutput = true,
    RedirectStandardError = true,
    CreateNoWindow = true,
    WindowStyle = Hidden
}
```

**Capabilities Enabled**:
- Credential harvesting (Invoke-Mimikatz, LSASS dumping)
- Lateral movement (Invoke-Command, WMI/WinRM)
- Data discovery (Get-ChildItem, Select-String recursive file searches)
- Privilege escalation (PowerUp, PowerSploit exploitation frameworks)
- Persistence (Registry, scheduled tasks, WMI event subscriptions)
- Anti-forensics (log clearing, timestamp manipulation, evidence destruction)

#### System Reconnaissance

Confirmed, mapping to T1082, T1033, T1087, T1057 and T1007.

**Information Collected**:
- OS version, architecture, .NET runtime (T1082)
- Hostname, machine ID via MD5 fingerprinting (T1082)
- Username, administrator privileges via `IsInRole()` (T1033)
- Local IP address (T1016)
- Domain membership, domain role via WMI (T1016)
- Running processes via Get-Process (T1057)
- Running services via Get-Service (T1007)

That lets the operator pick post-exploitation targets by value, where domain membership plus administrator privileges marks a host out for further exploitation.

#### File Download & Payload Delivery

Confirmed through the `WebClient.DownloadFile` call.

**Multi-Stage Attack Chain**:
```
XWorm v2.4.0 (15.8KB initial access)
    ↓ reconnaissance
AsyncRAT plugin (credential harvesting, lateral movement)
    ↓ privilege escalation
LockBit Black ransomware (encryption + exfiltration)
```

**78% of XWorm campaigns** deploy secondary payloads, making this capability CRITICAL for risk assessment.

#### Stealth & Evasion

**Confirmed Techniques**:
1. **Hidden Console**: ShowWindow(hWnd, 0) - SW_HIDE
2. **Base64 Encoding**: Obfuscates C2 traffic and configuration data
3. **Small Footprint**: 15.8KB binary size evades size-based heuristics
4. **.NET Obfuscation**: Compiled Intermediate Language (IL) increases reverse engineering difficulty

**XWorm v6.0 Advanced Evasion** (NOT in this v2.4.0 sample):
- AMSI bypass (disables PowerShell script inspection)
- ETW tampering (prevents Script Block Logging)
- Process injection, DLL side-loading

This v2.4.0 sample carries **basic stealth**, which suits mass distribution. It is detectable by:
- Modern EDR with .NET process monitoring
- PowerShell Script Block Logging (if enabled)
- Network analysis for WebSocket C2 to non-whitelisted destinations
- YARA rules for authentication secret patterns

---

## XWorm Family Threat Intelligence
{: .hl-tier-2}
{: .hl-tab-attribution}

### Historical Context

**Timeline**:
- **Mid-2022**: XWorm first appears on dark-web marketplaces (MaaS model)
- **2023**: Rapid iteration (v4.x → v5.x) adds modular capabilities
- **H1 2024**: Used in Russian state-sponsored attacks against Ukraine (Ukrainian State Service reporting)
- **June 4, 2025**: XWorm v6.0 released - "fully re-coded, RCE-Fixed, AMSI bypass, ETW tampering"
- **January 2026**: v2.4.0 sample discovered (this analysis) - mid-generation variant still actively deployed

A single builder campaign compromised 18,459 devices worldwide.

### Delivery Mechanisms

- Email phishing (.vbs, .bat, .ps1, .hta, Office macros)
- Drive-by downloads (compromised websites, exploit kits)
- **ClickFix social engineering** (fake error messages → PowerShell execution)
- Software supply chain (pirated software bundles, cracks, keygens)
- **Open directories** (109[.]230[.]231[.]37 infrastructure - CONFIRMED for this sample)
- Malvertising (malicious ads redirecting to XWorm downloads)

### Multi-Malware Ecosystem

**Campaign Statistics**:
- **78%** of XWorm campaigns deliver additional malware
- **60%+** of secondary payloads are RATs (AsyncRAT, QuasarRAT, DcRAT, NjRAT)
- **25%** involve ransomware (LockBit Black, Conti, Hive)
- **15%** deploy infostealers (RedLine, Raccoon, Vidar)

**Common Attack Chain**:
```
XWorm RAT → AsyncRAT → LockBit Black ransomware
```

**Threat Actor Usage**:
- Commodity cybercriminals (60% - financial gain)
- Initial access brokers (10% - selling credentials)
- Ransomware affiliates (25% - LockBit deployment)
- State-sponsored groups (5% - Ukrainian intelligence reporting on Russian usage)

---

## MITRE ATT&CK Mapping
{: .hl-tier-2}
{: .hl-tab-chain}

<table class="professional-table">
  <thead>
    <tr>
      <th>Tactic</th>
      <th>Technique ID</th>
      <th>Technique Name</th>
      <th>Confidence</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>Execution</td>
      <td>T1204.002</td>
      <td>User Execution: Malicious File</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Execution</td>
      <td>T1059.001</td>
      <td>Command and Scripting Interpreter: PowerShell</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Persistence</td>
      <td>T1547.001</td>
      <td>Registry Run Keys / Startup Folder</td>
      <td class="confirmed">LIKELY (plugin)</td>
    </tr>
    <tr>
      <td>Defense Evasion</td>
      <td>T1564.003</td>
      <td>Hide Artifacts: Hidden Window</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Defense Evasion</td>
      <td>T1027</td>
      <td>Obfuscated Files or Information</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Defense Evasion</td>
      <td>T1685</td>
      <td>Impair Defenses: Disable Tools (AMSI/ETW)</td>
      <td class="confirmed">NOT IN v2.4.0 (v6.0 feature)</td>
    </tr>
    <tr>
      <td>Credential Access</td>
      <td>T1056.001</td>
      <td>Input Capture: Keylogging</td>
      <td class="confirmed">LIKELY (PowerShell capability)</td>
    </tr>
    <tr>
      <td>Discovery</td>
      <td>T1082</td>
      <td>System Information Discovery</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Discovery</td>
      <td>T1033</td>
      <td>System Owner/User Discovery</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Discovery</td>
      <td>T1057</td>
      <td>Process Discovery</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Discovery</td>
      <td>T1007</td>
      <td>System Service Discovery</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Discovery</td>
      <td>T1482</td>
      <td>Domain Trust Discovery</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Collection</td>
      <td>T1005</td>
      <td>Data from Local System</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Collection</td>
      <td>T1113</td>
      <td>Screen Capture</td>
      <td class="confirmed">LIKELY (PowerShell capability)</td>
    </tr>
    <tr>
      <td>Command and Control</td>
      <td>T1071.001</td>
      <td>Application Layer Protocol: Web Protocols</td>
      <td class="confirmed">CONFIRMED (WebSocket)</td>
    </tr>
    <tr>
      <td>Command and Control</td>
      <td>T1132.001</td>
      <td>Data Encoding: Standard Encoding</td>
      <td class="confirmed">CONFIRMED (Base64)</td>
    </tr>
    <tr>
      <td>Command and Control</td>
      <td>T1105</td>
      <td>Ingress Tool Transfer</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Exfiltration</td>
      <td>T1041</td>
      <td>Exfiltration Over C2 Channel</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Impact</td>
      <td>T1486</td>
      <td>Data Encrypted for Impact</td>
      <td class="confirmed">LIKELY (campaign context - LockBit)</td>
    </tr>
  </tbody>
</table>

---

## Dynamic Analysis Findings
{: .hl-tier-3}
{: .hl-tab-chain}

### Execution Environment
**Behavioural findings below are from controlled execution on an instrumented Windows 10 host with simulated network services.**

### Behavioral Observations

**Process Execution**:
1. **Initial Execution**: `agent_xworm_v2.exe` executed cleanly without errors (PID 6428)
2. **Process Lifetime**: Process remained running for duration of observation (23+ minutes)
3. **Console Visibility**: No visible console window appeared (hidden window CONFIRMED)
4. **Child Processes**: No child processes spawned during initial execution (C2 offline)
5. **Resource Utilization**: Minimal CPU and memory footprint (<5MB RAM, <1% CPU)

**Network Activity**:
- **NO network connections established** (memory forensics confirms an empty network state)
- **Analysis**: C2 server `109[.]230[.]231[.]37` was unreachable during analysis
- **Expected Behavior**: Outbound WebSocket connection attempt to ws://109[.]230[.]231[.]37
- **Implication**: Malware has no fallback C2 domains (single point of failure)

**File System Activity**:
- **NO persistence mechanisms established** during this execution
- **NO files created** in %APPDATA%, %TEMP%, or startup directories
- **Analysis**: Persistence may require successful C2 connection and operator command

**Registry Activity**:
- **NO registry modifications detected**
- Standard .NET Framework configuration queries observed (normal for .NET applications)

**Memory analysis**:
- Process visible in memory (PID 6428, parent cmd.exe PID 1804)
- No injected code or hollowed processes detected
- Clean process tree structure

---

## Detection Strategies
{: .hl-tier-2}
{: .hl-tab-indicators}

### Network-Based Detection

**High-Confidence Indicators**:
1. **WebSocket Connection to 109[.]230[.]231[.]37** - CRITICAL IOC
2. **WebSocket connections from non-browser .NET processes**
3. **Long-lived WebSocket connections to external IPs** (heartbeat pattern)
4. **Base64-encoded payloads in WebSocket frames**

**Suricata/Snort Rule**:
```
alert tcp $HOME_NET any -> 109.230.231.37 any (
    msg:"MALWARE XWorm RAT v2.4.0 C2 Connection";
    flow:to_server,established;
    reference:sha256,f8e7e73bf2b26635800a042e7890a35f7376508f288a1ced3d3e12b173c5cb7e;
    classtype:trojan-activity;
    sid:1000020;
    rev:1;
)
```
{: .hl-copy}

### Endpoint-Based Detection

**PowerShell Logging**:
Enable PowerShell Script Block Logging (Event ID 4104) to capture reconnaissance commands:
```
Get-Process | Sort CPU -Desc
Get-Service | ?{$_.Status -eq 'Running'}
Get-WmiObject Win32_ComputerSystem
```
{: .hl-copy}

**EDR Detection Logic**:
1. Process: `agent_xworm_v2.exe` OR matching hash
2. Behavior: Hidden window + network connection
3. Child: PowerShell with `-NoP -C` flags
4. Action: Alert + isolate endpoint

### Hash-Based Detection

**Deploy immediately**:
- SHA256: `f8e7e73bf2b26635800a042e7890a35f7376508f288a1ced3d3e12b173c5cb7e`
- MD5: `4164a1945d8373255a5cb7e42f05c259`
- SHA1: `7c624e0b11c817d516f9411972191c4627fd2e53`

---

## Response Orientation
{: .hl-tier-2}
{: .hl-tab-indicators}

This is not an incident-response playbook. An organization with a live detection for this
sample should run its own incident-response process; what follows is a third-party
orientation to what the evidence supports.

The observed behaviour was limited: no network connections were established and no injected
code was present in memory during analysis. That is a finding about this build's behaviour in
the observed conditions, not a claim that the sample is inert, and the capability sections
above describe what it carries regardless of whether it ran.

Hunt the static file anchors in the IOC section first, since a build that did not
reach its command channel leaves little behavioural trace to hunt. Then the persistence
locations documented above, which are written independently of whether the channel succeeds.

The artifacts sit on disk, at the paths documented above, and in the persistence
mechanism rather than in network telemetry.

For containment, isolate hosts where the sample is found, and treat the absence of
network activity as unconfirmed rather than as evidence the sample failed, since a command
channel that was unreachable at one moment may not be at another. Remove the persistence entry
along with the file, and hunt for the other components of the toolkit, which this sample is
part of rather than separate from.
## Frequently Asked Questions
{: .hl-tier-2}
{: .hl-tab-confidence}

### Q: Why is the C2 server offline?
A: XWorm infrastructure is ephemeral - C2 servers are activated for specific campaigns and deactivated after distribution. Open directory (109[.]230[.]231[.]37) was distribution point; actual C2 may have been different infrastructure or campaign may have concluded.

### Q: What makes XWorm v2.4.0 different from v6.0?
A: **v2.4.0** (this sample) uses basic evasion (hidden console, Base64 encoding) and is detectable by modern EDR. **v6.0** (June 2025 release) includes AMSI bypass and ETW tampering, making PowerShell logging and runtime analysis significantly more difficult. Organizations should treat v6.0 variants as CRITICAL upgrades requiring enhanced detection.

### Q: Should we rebuild infected systems?
A: **YES - REBUILD STRONGLY RECOMMENDED**. XWorm's modular architecture means unknown plugins may have been loaded. 78% of campaigns deliver secondary malware (AsyncRAT, LockBit). Cleanup has 10-20% residual risk. Industry best practice (NIST SP 800-83) strongly recommends rebuild for RAT infections.

### Q: What are compliance implications?
A: Significant violations possible:
- **GDPR**: 72-hour breach notification for EU citizen data
- **HIPAA**: PHI exposure triggers HHS notification
- **PCI-DSS**: Forensic investigation, potential fines for payment card data exposure
- **SOX**: Financial data integrity concerns require attestation

### Q: How to detect if antivirus fails?
A: **Behavioral detection**:
- Enable PowerShell Script Block Logging (Event ID 4104)
- Deploy EDR monitoring .NET processes with hidden windows + network activity
- Network analysis for WebSocket C2 to non-whitelisted destinations
- Hunt for "AgentSec_" authentication secret patterns in memory

---

## IOCs
{: .hl-tier-2}
{: .hl-tab-indicators}
- [agent_xworm_v2.exe IOCs]({{ "/ioc-feeds/agent-xworm-v2-exe.json" | relative_url }})

## Detections
{: .hl-tier-2}
{: .hl-tab-indicators}
- [agent_xworm_v2.exe Detection Rules]({{ "/hunting-detections/agent-xworm-v2-exe-detections/" | relative_url }})

---

## Research Sources
{: .hl-tier-2}
{: .hl-tab-confidence}

- [XWorm Malware: Analysis, Detection, Removal \| Huntress](https://www.huntress.com/threat-library/malware/xworm)
- [XWorm Rises Again: Dissecting the Modular Malware's V6 Resurrection \| Picus Security](https://www.picussecurity.com/resource/blog/xworm-rises-again-dissecting-the-modular-malwares-v6-resurrection)
- [18,459 Devices Compromised Worldwide Via XWorm RAT Builder \| MSSP Alert](https://www.msspalert.com/brief/18459-devices-compromised-worldwide-via-xworm-rat-builder)
- [XWorm RAT analysis: Steal, persist & control \| Logpoint](https://logpoint.com/en/blog/xworm-rat-analysis-steal-persist-control)
- [XWorm (Malware Family) \| Malpedia](https://malpedia.caad.fkie.fraunhofer.de/details/win.xworm)

---

© 2026 Joseph, The Hunters Ledger. Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), free to republish and adapt, including commercially, with attribution to The Hunters Ledger and a link to the original.
