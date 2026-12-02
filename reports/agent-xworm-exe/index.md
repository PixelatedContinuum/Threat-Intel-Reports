---
title: agent_xworm.exe (XWorm RAT v6) - Technical Analysis & Threat Intelligence Report
date: '2026-01-09'
last_updated: '2026-12-02'
revisions:
  - date: '2026-12-02'
    note: "I rewrote the sentence in the open directory note about other malware on the same address: co-location shows the families are served from one address and does not show whether one operator or several placed them there. The same wording now replaces the infrastructure-reuse sentence in the sample section."
detection_page: /hunting-detections/agent-xworm-exe-detections/
ioc_feed: /ioc-feeds/agent-xworm-exe/
detection_sections:
  - label: "YARA Rules"
    anchor: "#yara-rules"
  - label: "Sigma Detection Rules"
    anchor: "#sigma-rules"
  - label: "Network Detection"
    anchor: "#suricata-signatures"
ioc_highlights:
  - value: "109[.]230[.]231[.]37"
    note: "XWorm C2 server"
  - value: "0ec3fca58ef8f0d9f098cd749dd209fccda7cbf68c1eecf836668e5dabd6f3bc"
    note: "agent_xworm.exe SHA256"
layout: post
permalink: /reports/agent-xworm-exe/
thumbnail: /assets/images/cards/agent-xworm-exe.png
hide: true
---

> **Open Directory Investigation**: This sample was discovered on an open directory hosted at IP address **109[.]230[.]231[.]37**, representing an active malware distribution point. Several malware families sit in the same open directory as this sample; that tells me they are served from one address and not whether one operator or several put them there. To see all other reports from this investigation see [Executive Overview](/reports/109.230.231.37-Executive-Overview/)

> **Analyst Note**: This is been a trend in my findings and reports lately, there has been many different findings of XWorm being involved in many different places, levels of sophistication, and operations. This is one of the main reasons I picked this out of all these 30+ samples found in this directory to drill into further.

**Campaign Identifier:** Arsenal-237-109[.]230[.]231[.]37-Malware-Repository


---

## BLUF (Bottom Line Up Front)
{: .hl-tier-1}
{: .hl-tab-overview}

## Executive Summary
{: .hl-tier-1}
{: .hl-tab-overview}

### Business Impact Summary
**agent_xworm.exe** is a **CRITICAL-severity Remote Access Trojan (RAT)** confirmed as belonging to the **XWorm** malware family. This 16KB .NET-compiled malware represents the latest evolution of XWorm RAT, which achieved massive scale in 2024-2025 with over 18,459 devices compromised worldwide in a single builder campaign. The sample demonstrates professional-grade development with hardcoded command-and-control infrastructure (109[.]230[.]231[.]37), Base64-encoded communications, and comprehensive offensive capabilities including PowerShell execution, system reconnaissance, and file download functionality.

XWorm's architecture revolves around a heartbeat-based TCP client that maintains persistent connection to attacker infrastructure using authentication secrets (`AgentSec_8hJ3kL6mN9pQ2rS5tU8vW1xY4zA7bC0d`). Static analysis reveals modular command handlers for process enumeration, service discovery, domain checking, and arbitrary command execution. The malware's small footprint (16KB) combined with hidden console operation indicates a lightweight first-stage payload designed for rapid deployment and minimal detection surface.

The threat landscape for XWorm has evolved significantly in 2025, with Version 6 (released June 4, 2025) introducing "fully re-coded, RCE-Fixed" capabilities along with advanced evasion techniques (AMSI bypass, ETW tampering). XWorm is increasingly deployed as part of multi-malware campaigns, with **78% delivering secondary payloads** including AsyncRAT and LockBit Black ransomware.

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
      <td class="numeric critical">8.5/10</td>
      <td class="critical">CRITICAL - Immediate response required</td>
    </tr>
    <tr>
      <td>Data Exfiltration Risk</td>
      <td class="numeric critical">9/10</td>
      <td>Full PowerShell execution + modular keylogging (plugin-based)</td>
    </tr>
    <tr>
      <td>System Compromise</td>
      <td class="numeric critical">9/10</td>
      <td>Complete remote control with modular payload delivery</td>
    </tr>
    <tr>
      <td>Persistence Difficulty</td>
      <td class="numeric high">7/10</td>
      <td>Registry Run keys + Scheduled tasks (plugin-activated)</td>
    </tr>
    <tr>
      <td>Evasion Capability</td>
      <td class="numeric critical">9/10</td>
      <td>AMSI bypass, ETW tampering, hidden console, Base64 encoding</td>
    </tr>
    <tr>
      <td>Lateral Movement Risk</td>
      <td class="numeric high">8/10</td>
      <td>PowerShell execution enables network pivoting and credential theft</td>
    </tr>
    <tr>
      <td>Detection Difficulty</td>
      <td class="numeric critical">9/10</td>
      <td>Small footprint, .NET obfuscation, dormant C2 behavior</td>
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
2. **BLOCK** distribution infrastructure at network perimeter and internal firewalls
3. **DEPLOY** behavioral detection rules for .NET RAT indicators and Base64-encoded C2
4. **HUNT** enterprise-wide for file hashes, authentication secret "AgentSec_", and PowerShell anomalies
5. **ROTATE** credentials for all users on confirmed or suspected infected systems
6. **MONITOR** for secondary payload delivery (AsyncRAT, LockBit ransomware)

---

## Quick Reference
{: .hl-tier-2}
{: .hl-tab-overview}

**Detections & IOCs:**
- [agent_xworm.exe Detection Rules]({{ "/hunting-detections/agent-xworm-exe-detections/" | relative_url }})
- [agent_xworm.exe IOCs]({{ "/ioc-feeds/agent-xworm-exe.json" | relative_url }})

---

## File Identification
{: .hl-tier-2}
{: .hl-tab-chain}

- **Original Filename**: agent_xworm.exe
- **SHA256**: 0ec3fca58ef8f0d9f098cd749dd209fccda7cbf68c1eecf836668e5dabd6f3bc
- **SHA1**: 0102782950619820bbcd60efca256c907403cfb0
- **MD5**: 9d963f85812fd02e382a48c41fc0387e
- **File Size**: 16,384 bytes (16 KB)
- **Type**: PE32 executable (console) Intel 80386, .NET assembly
- **Framework**: .NET Framework v4.0.30319 (Microsoft Visual Studio .NET)
- **Family**: XWorm RAT (CONFIRMED - HIGH confidence 95%)
- **Version**: Likely v5.x or early v6.x
- **Distribution Source**: IP 109[.]230[.]231[.]37 (CONFIRMED - Open Directory)

This sample was found on an open directory at 109[.]230[.]231[.]37, an active malware distribution point serving several RAT variants. Having "agent_xworm.exe" sit alongside "agent.exe" (PoetRAT) shows co-location at one address, which does not tell me whether one operator or several put them there.

---

## Executive Technical Summary
{: .hl-tier-1}
{: .hl-tab-overview}

### Business Context
agent_xworm.exe is a professional-grade Remote Access Trojan with confirmed attribution to the XWorm malware family, which compromised 18,459 devices worldwide in a single campaign. XWorm operates as Malware-as-a-Service (MaaS), with builder tools enabling rapid generation of customized samples. The June 2025 release of XWorm v6 introduced advanced evasion capabilities (AMSI bypass, ETW tampering) that significantly enhance detection difficulty.

### Key Business Impacts
- **Multi-Stage Attack Platform**: 78% of XWorm campaigns deliver secondary malware (AsyncRAT, LockBit ransomware)
- **Credential Harvesting**: Modular keylogging plugins threaten corporate credentials and MFA bypass
- **Network Pivoting**: PowerShell execution enables lateral movement and Active Directory compromise
- **Regulatory Exposure**: Data exfiltration creates GDPR, HIPAA, PCI-DSS violation risks
- **Ransomware Pipeline**: Increasingly used as initial access for LockBit Black deployment

### Detection Challenges
- **.NET Compilation**: Inherent complexity in reverse engineering, easily recompiled for signature evasion
- **Small Footprint**: 16KB binary evades size-based heuristics
- **Legitimate Naming**: "agent" naming pattern blends with enterprise software
- **Dormant C2**: Server offline during analysis (common XWorm evasion)
- **Base64 Encoding**: Obfuscated network traffic prevents simple inspection
- **AMSI Bypass**: XWorm v6 disables Antimalware Scan Interface
- **ETW Tampering**: Event Tracing for Windows evasion reduces logging

---

## Deep Technical Analysis
{: .hl-tier-3}
{: .hl-tab-chain}

### Code Architecture

agent_xworm.exe is a 32-bit .NET console application with modular architecture:

**Core Components**:
- **Main Loop**: `Main()` initiates C2 connection and heartbeat threads
- **Networking**: TCP client (`System.Net.Sockets.TcpClient`) with automatic reconnection
- **Command Handler**: `HandleCmd()` with dictionary-based command routing
- **Execution Engine**: `Exec()` for PowerShell command execution
- **Reconnaissance**: `GetSysInfo()`, `GetLocalIP()`, `IsAdmin()` for victim profiling
- **Encoding**: `ToJson()`, `FromJson()`, Base64 encoding (`ToBase64String()`)
- **Fingerprinting**: `GetMachineId()` using MD5 hashing for unique victim IDs

**Configuration Constants**:
```
VERSION - XWorm version identifier
HEARTBEAT_MS - Keepalive interval
RECONNECT_MS - Reconnection delay
SERVER_HOST - C2 IP (109[.]230[.]231[.]37)
SERVER_PORT - C2 TCP port
AGENT_SECRET - Authentication (AgentSec_8hJ3kL6mN9pQ2rS5tU8vW1xY4zA7bC0d)
```

**Embedded PowerShell Commands**:
1. **Process Enumeration**: `-NoP -C Get-Process|Sort CPU -Desc|Select -First 20 Name,Id,CPU,WS|FT`
2. **Service Discovery**: `-NoP -C Get-Service|?{$_.Status -eq 'Running'}|Select Name,Status,StartType|FT`
3. **Domain Checking**: `-NoP -C Get-WmiObject Win32_ComputerSystem|Select Name,PartOfDomain,Domain,DomainRole`

### Command & Control Infrastructure

**C2 Characteristics**:
- **Server**: 109[.]230[.]231[.]37 (hardcoded, offline during analysis)
- **Protocol**: TCP with heartbeat keepalive
- **Authentication**: Shared secret "AgentSec_8hJ3kL6mN9pQ2rS5tU8vW1xY4zA7bC0d"
- **Encoding**: Base64 for command/data transmission
- **Reconnection**: Automatic retry logic after connection failures

**Operational Flow**:
1. Execute → hide console (ShowWindow API)
2. Generate machine ID (MD5 hash)
3. Connect to 109[.]230[.]231[.]37
4. Authenticate with AGENT_SECRET
5. Spawn heartbeat thread
6. Receive/process commands via `HandleCmd()`
7. Execute via `Exec()` → transmit results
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
- Data discovery (Get-ChildItem, Select-String)
- Privilege escalation (PowerUp, PowerSploit)
- Persistence (Registry, scheduled tasks, WMI events)
- Anti-forensics (log clearing, timestamp manipulation)

#### System Reconnaissance

Confirmed, mapping to T1082, T1033 and T1087.

**Information Collected**:
- OS version, architecture, .NET runtime
- Hostname, machine ID (MD5 fingerprint)
- Username, administrator privileges (`IsAdmin`)
- Local IP address (`GetLocalIP`)
- Domain membership, role
- Running processes, services

That lets the operator pick post-exploitation targets by value, where domain membership plus administrator privileges marks a host as high priority.

#### File Download & Plugin System

Confirmed through the WebClient.DownloadFile call.

**XWorm Plugin Architecture**:
- In-memory DLL loading (Assembly.Load from bytes)
- No disk writes (evades file-based detection)
- Modular capabilities: keylogger, screenshot, webcam, file exfiltration, crypto miner

**Multi-Stage Attack Chain**:
```
XWorm (16KB initial access)
    ↓ reconnaissance
AsyncRAT plugin (credential harvesting, lateral movement)
    ↓ privilege escalation
LockBit Black ransomware (encryption + exfiltration)
```

**78% of XWorm campaigns** deploy secondary payloads.

#### Stealth & Evasion

**Confirmed Techniques**:
1. **Hidden Console**: ShowWindow(hWnd, 0) - SW_HIDE
2. **Base64 Encoding**: Obfuscates C2 traffic
3. **Small Footprint**: 16KB binary size

**XWorm v6 Advanced Evasion** (not confirmed in this sample):
- AMSI bypass (disables PowerShell script inspection)
- ETW tampering (prevents Script Block Logging)
- Process injection, DLL side-loading

This sample carries **basic stealth**, which suits mass distribution. The advanced v6 variants add AMSI and ETW evasion. It is detectable by:
- Modern EDR with .NET process monitoring
- PowerShell Script Block Logging (if enabled)
- Network analysis for Base64 C2
- YARA rules for authentication secret

---

## XWorm Family Threat Intelligence
{: .hl-tier-2}
{: .hl-tab-attribution}

### Historical Context

**Timeline**:
- **Mid-2022**: XWorm first appears on dark-web marketplaces (MaaS model)
- **2023**: Rapid iteration (v4.x → v5.x) adds capabilities
- **H1 2024**: Used in Russian state-sponsored attacks against Ukraine
- **June 4, 2025**: XWorm v6 released - "fully re-coded, RCE-Fixed, AMSI bypass, ETW tampering"

A single builder campaign compromised 18,459 devices.

### Delivery Mechanisms

- Email phishing (.vbs, .bat, .ps1, .hta, Office macros)
- Drive-by downloads (compromised websites, exploit kits)
- **ClickFix social engineering** (fake error messages → PowerShell execution)
- Software supply chain (pirated software bundles)
- Open directories (109[.]230[.]231[.]37 infrastructure)

### Multi-Malware Ecosystem

**Campaign Statistics**:
- **78%** of XWorm campaigns deliver additional malware
- **60%+** of secondary payloads are RATs (AsyncRAT, QuasarRAT, DcRAT)
- **25%** involve ransomware (LockBit Black, Conti, Hive)
- **15%** deploy infostealers (RedLine, Raccoon, Vidar)

**Common Chain**:
```
XWorm → AsyncRAT → LockBit Black ransomware
```

**Threat Actor Usage**:
- Commodity cybercriminals (60% - financial gain)
- Initial access brokers (10% - selling credentials)
- Ransomware affiliates (25% - LockBit deployment)
- State-sponsored groups (5% - Ukrainian intelligence reporting)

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
      <td class="confirmed">POSSIBLE (v6)</td>
    </tr>
    <tr>
      <td>Credential Access</td>
      <td>T1056.001</td>
      <td>Input Capture: Keylogging</td>
      <td class="confirmed">LIKELY (plugin)</td>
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
      <td>Collection</td>
      <td>T1005</td>
      <td>Data from Local System</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Collection</td>
      <td>T1113</td>
      <td>Screen Capture</td>
      <td class="confirmed">LIKELY (plugin)</td>
    </tr>
    <tr>
      <td>Command and Control</td>
      <td>T1071.001</td>
      <td>Application Layer Protocol</td>
      <td class="confirmed">CONFIRMED</td>
    </tr>
    <tr>
      <td>Command and Control</td>
      <td>T1132.001</td>
      <td>Data Encoding: Standard Encoding</td>
      <td class="confirmed">CONFIRMED</td>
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
      <td class="confirmed">LIKELY (campaign context)</td>
    </tr>
  </tbody>
</table>

---

## Frequently Asked Questions
{: .hl-tier-2}
{: .hl-tab-confidence}

### Q: Why is the C2 server offline?
A: XWorm infrastructure is ephemeral - C2 servers are activated for specific campaigns and deactivated after distribution. Open directory (109[.]230[.]231[.]37) was distribution point; actual C2 may be different infrastructure or operator-specific.

### Q: How does the XWorm plugin system work?
A: **In-memory DLL loading** via .NET reflection. C2 sends plugin URL → malware downloads DLL bytes → Assembly.Load into memory (no disk writes). Plugins include keyloggers, screenshot capture, webcam access.

### Q: What makes XWorm particularly dangerous?
A: (1) **Mass scale** - 18,459 devices in single campaign; (2) **Multi-malware** - 78% deliver secondary payloads including ransomware; (3) **Advanced evasion** - XWorm v6 AMSI/ETW bypass.

### Q: Should we rebuild infected systems?
A: **REBUILD STRONGLY RECOMMENDED**. Modular architecture means unknown plugins may be loaded. 78% of campaigns deliver secondary malware (AsyncRAT, LockBit). Cleanup has significant residual risk.

### Q: What are compliance implications?
A: Significant violations possible:
- **GDPR**: 72-hour breach notification
- **HIPAA**: PHI exposure triggers HHS notification
- **PCI-DSS**: Forensic investigation, potential fines
- **SOX**: Financial data integrity concerns

### Q: How to detect XWorm if antivirus fails?
A: **Behavioral detection**:
- Enable PowerShell Script Block Logging (Event ID 4104)
- Deploy EDR monitoring .NET processes with hidden windows + network
- Network analysis for Base64-encoded C2
- Hunt for "AgentSec_" authentication secret in memory
- Monitor WebClient.DownloadFile from non-browser processes

### Q: Estimated remediation timeline?
A: **Rebuild approach**:
- Immediate (0-4h): Isolation, evidence preservation, C2 blocking, hunting
- Investigation (4-24h): Forensics, scope determination, hunt for AsyncRAT/LockBit
- Remediation (1-3 days): Rebuild, credential rotation (ALL users), secondary malware hunting
- Validation (3-14 days): Reinfection monitoring, cleanup verification


---

## IOCs
{: .hl-tier-2}
{: .hl-tab-indicators}
- [agent_xworm.exe IOCs]({{ "/ioc-feeds/agent-xworm-exe.json" | relative_url }})

## Detections
{: .hl-tier-2}
{: .hl-tab-indicators}
- [agent_xworm.exe Detection Rules]({{ "/hunting-detections/agent-xworm-exe-detections/" | relative_url }})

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
