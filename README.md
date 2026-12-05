# Incident Report: Emotet Malware & Domain Controller C2 Traffic Analysis

> **Repository:** `SOC-Investigations` · **Case ID:** `IR-2020-0528-EMOTET` · **Classification:** TLP:AMBER (internal use)

| Field | Value |
|---|---|
| **Severity** | 🔴 Critical (domain controller affected) |
| **Status** | Analysis complete, containment recommended |
| **Analyst** | IU2441230481 (CSE F) |
| **Evidence** | `2020-05-28-traffic-analysis-exercise.pcap` (8,127 KiB, 12,953 packets) |
| **Capture window** | 2020-05-28 13:56:13 → +00:21:32 |
| **Tooling** | Wireshark 4.6.4 (Kali Linux), VirusTotal |
| **Detection source** | Manual PCAP review (display filter `http`) |

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Scope & Methodology](#2-scope--methodology)
3. [Infected Hosts](#3-infected-hosts)
4. [Attack Timeline](#4-attack-timeline)
5. [Technical Findings](#5-technical-findings)
6. [Indicators of Compromise (IOCs)](#6-indicators-of-compromise-iocs)
7. [MITRE ATT&CK Mapping](#7-mitre-attck-mapping)
8. [Remediation Steps](#8-remediation-steps)
9. [Detection Opportunities](#9-detection-opportunities)
10. [Limitations & Confidence](#10-limitations--confidence)
11. [Appendix: Reproduction Filters](#11-appendix-reproduction-filters)
12. [References](#12-references)

---

## 1. Executive Summary

Analysis of a 21-minute network capture identified **two compromised internal hosts** communicating with external infrastructure over **unencrypted HTTP**:

- `10.5.28.229`, a Windows 7 workstation (hostname string `CAT-BOMB-W7-PC` seen in beacon URI)
- `10.5.28.8`, a **domain controller** (hostname string `CATBOMBER-DC` seen in beacon URI)

Of 12,953 packets, 26 (0.2%) were HTTP. This small slice contained the full evidence of compromise: periodic **HTTP POST beacons** to two external servers whose URI paths embed the victim hostname, plus **GET requests for "image" files** (`imgpaper.png`, `cursor.png`) from a server at `162.216.0.163`. The client used the User-Agent `WinHTTP loader/1.0`, which is not a browser and is typical of malware loaders.

Two files retrieved or related to this activity were hashed and submitted to VirusTotal. Both are **Windows executables disguised with image extensions** and were flagged by **59/71** and **62/72** engines respectively, with consensus labels `trojan.emotet/erph`.

**Business impact:** A compromised domain controller means credentials, Group Policy and trust relationships for the whole domain must be treated as exposed. Emotet-family infections are commonly used as a delivery stage for secondary payloads, including banking trojans and ransomware.

**Immediate recommendation:** Isolate both hosts, block the IOCs in Section 6, and begin domain-wide credential recovery (Section 8) before any other remediation work.

---

## 2. Scope & Methodology

| Step | Action | Result |
|---|---|---|
| 1 | Opened the PCAP in Wireshark 4.6.4 | 12,953 records, pcap format |
| 2 | Applied display filter `http` | 26 packets (0.2%) displayed |
| 3 | Inspected requests: method, host, URI, User-Agent | Beacon POSTs and suspicious image GETs identified |
| 4 | Expanded packet 9236 across Ethernet, IPv4, TCP and HTTP layers | Loader User-Agent confirmed; hex pane matched decoded fields |
| 5 | Hashed the image-extension files (SHA-256) and queried VirusTotal | Both flagged as Emotet-family trojans |

**Out of scope:** endpoint forensics, memory analysis, email/initial-access review, and sandbox detonation. None of these artifacts were available.

---

## 3. Infected Hosts

| Host IP | Role (inferred) | Hostname evidence | Observed behavior | Priority |
|---|---|---|---|---|
| `10.5.28.8` | **Domain Controller** | `CATBOMBER-DC_...` in POST URI | POST beacon to `203.176.135.102`; GETs to `162.216.0.163` and `116.202.55.106` | 🔴 P1 |
| `10.5.28.229` | Windows 7 workstation | `CAT-BOMB-W7-PC_...` in POST URI | POST beacon to `36.89.106.69`; GETs to `162.216.0.163` and `69.195.159.158` | 🔴 P1 |

> Roles are inferred from hostname strings embedded in the beacon URIs. Confirm against the asset inventory / DHCP / AD records.

### Observed HTTP requests

| Packet | Rel. time (s) | Source | Destination | Request |
|---:|---:|---|---|---|
| 1686 | 566.64 | `10.5.28.229` | `36.89.106.69` | `POST /yas33/CAT-BOMB-W7-PC_...` |
| 2718 | 862.35 | `10.5.28.8` | `162.216.0.163` | `GET /ico/VidT6cErs` |
| 3034 | 881.49 | `10.5.28.229` | `69.195.159.158` | `GET /text` |
| 3045 | 884.03 | `10.5.28.8` | `116.202.55.106` | `GET /` |
| 4030 | 909.63 | `10.5.28.229` | `162.216.0.163` | `GET /images/imgpaper.png` |
| 9236 | 1078.27 | `10.5.28.229` | `162.216.0.163` | `GET /images/cursor.png` |
| 12886 | 1285.56 | `10.5.28.8` | `203.176.135.102` | `POST /jim734/CATBOMBER-DC_...` |

---

## 4. Attack Timeline

Times are derived from relative capture offsets added to the capture start (2020-05-28 13:56:13). Capture-local time zone, approximate to the second.

| Approx. time | Offset | Event |
|---|---|---|
| 13:56:13 | 0 s | Capture begins |
| ~14:05:39 | 566 s | `10.5.28.229` sends first C2 POST to `36.89.106.69` (`/yas33/...`) |
| ~14:10:35 | 862 s | `10.5.28.8` (DC) requests `/ico/VidT6cErs` from `162.216.0.163` |
| ~14:10:54 | 881 s | `10.5.28.229` requests `/text` from `69.195.159.158` |
| ~14:10:57 | 884 s | `10.5.28.8` requests `/` from `116.202.55.106` |
| ~14:11:22 | 909 s | `10.5.28.229` downloads `/images/imgpaper.png` from `162.216.0.163` |
| ~14:14:11 | 1078 s | `10.5.28.229` requests `/images/cursor.png` (User-Agent `WinHTTP loader/1.0`) |
| ~14:17:38 | 1285 s | `10.5.28.8` (DC) sends C2 POST to `203.176.135.102` (`/jim734/...`) |
| 14:18:05 | 1292 s | Capture ends |

---

## 5. Technical Findings

### F-01: Loader-style User-Agent over plaintext HTTP
Packet 9236 (`10.5.28.229:49564 → 162.216.0.163:80`, 209 bytes on wire, TCP Seq 1 / Ack 1 / Len 155) carried:

```
GET /images/cursor.png HTTP/1.1
Host: 162.216.0.163
User-Agent: WinHTTP loader/1.0
```

A bare IP in the `Host` header and a non-browser User-Agent requesting an image from a host with no domain name is highly anomalous for a workstation.

### F-02: Executables disguised as images
The files `imgpaper.png` and `WIN_20261009_15_19_08_Pro.jpg` (both 492.00 KB) are **Windows PE executables**, not images. VirusTotal behavior tags include `peexe`, `persistence`, `direct-cpu-clock-access` and `checks-user-input`.

| File | SHA-256 | Size | Detections | Labels |
|---|---|---|---|---|
| `imgpaper.png` | `934c84524389ecfb...9086bcc79a` | 492.00 KB | **59 / 71** | `trojan.emotet/erph`, emotet, erph, mansabo |
| `WIN_20261009_15_19_08_Pro.jpg` | `4e76d73f3b303e481036...c80b2fed1` | 492.00 KB | **62 / 72** | `trojan.emotet/erph`, emotet, erph, mansabo |

### F-03: Hostname-bearing POST beacons (C2 check-in)
Both infected hosts POST to external servers with URIs of the form `/<group-tag>/<HOSTNAME>_<OS-version>.<ID>/<command>/`, for example `/yas33/CAT-BOMB-W7-PC_...` and `/jim734/CATBOMBER-DC_...`. Embedding the victim hostname and Windows build in the path is a **bot registration/check-in pattern**.

> **Analyst note:** This URI structure resembles Trickbot-style C2 check-ins, and some AV vendor signatures on the samples reference Trickpak. Emotet is a well-documented loader for Trickbot. The Emotet label is VirusTotal consensus; the secondary-payload assessment is the analyst's inference and should be confirmed by sandbox analysis.

### F-04: Domain controller beaconing
`10.5.28.8` performed both outbound GETs to attacker infrastructure and a C2 POST. DCs rarely browse the internet, so any outbound HTTP from one is a high-fidelity alert on its own.

---

## 6. Indicators of Compromise (IOCs)

> All network indicators are **defanged**. Refang only inside controlled tooling.

### 6.1 Network indicators

| Type | Indicator | Context | Confidence |
|---|---|---|---|
| IPv4 | `36[.]89[.]106[.]69` | C2 POST `/yas33/...` (from `.229`) | High |
| IPv4 | `203[.]176[.]135[.]102` | C2 POST `/jim734/...` (from DC `.8`) | High |
| IPv4 | `162[.]216[.]0[.]163` | Hosts `/images/imgpaper.png`, `/images/cursor.png`, `/ico/VidT6cErs` | High |
| IPv4 | `69[.]195[.]159[.]158` | `GET /text` (from `.229`) | Medium |
| IPv4 | `116[.]202[.]55[.]106` | `GET /` (from DC `.8`) | Medium |
| User-Agent | `WinHTTP loader/1.0` | Non-browser loader UA | High |
| URI pattern | `/<tag>/<HOSTNAME>_W<build>.<ID>/<n>/` | Bot check-in structure | High |
| URI | `/images/imgpaper.png`, `/images/cursor.png`, `/ico/VidT6cErs` | Payload retrieval | High |

### 6.2 File indicators

| Type | Value | Notes |
|---|---|---|
| SHA-256 | `934c84524389ecfb...9086bcc79a` | `imgpaper.png`, 59/71, Emotet-family |
| SHA-256 | `4e76d73f3b303e481036...c80b2fed1` | `WIN_20261009_15_19_08_Pro.jpg`, 62/72, Emotet-family |
| Filename | `imgpaper.png`, `WIN_20261009_15_19_08_Pro.jpg` | PE files with image extensions |
| Detection name | `trojan.emotet/erph` | VirusTotal popular threat label |

> ⚠️ Hashes are truncated in the source worksheet. Re-hash the extracted objects (`File > Export Objects > HTTP`) and record full 64-character SHA-256 values before loading into a TIP/EDR.
>
> The second sample is a *related* file of identical size; its direct presence in this PCAP was not demonstrated in the source material.

### 6.3 Host indicators (to hunt for)

| Type | Indicator |
|---|---|
| Hostname strings in outbound URIs | `CAT-BOMB-W7-PC`, `CATBOMBER-DC` |
| VT behavior tags | `peexe`, `persistence`, `checks-user-input`, `direct-cpu-clock-access`, `runtime-modules`, `spreader` |

---

## 7. MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence | Status |
|---|---|---|---|---|
| Initial Access | Phishing (typical Emotet vector) | T1566 | Not in PCAP; typical for Emotet | ⚪ Assumed, not observed |
| Execution | User Execution: Malicious File | T1204.002 | Disguised PE delivered to workstation | 🟡 Probable |
| Defense Evasion | Masquerading: Match Legitimate Name or Location / File Type | T1036.008 | PE files named `.png` / `.jpg` | 🟢 Observed (VT behavior + extension mismatch) |
| Persistence | Boot or Logon Autostart Execution | T1547 | VT tag `persistence` | 🟡 Sandbox-reported |
| Discovery | System Information Discovery | T1082 | Hostname and OS build in beacon URI | 🟢 Observed |
| Command and Control | Application Layer Protocol: Web Protocols | T1071.001 | HTTP POST/GET beacons | 🟢 Observed |
| Command and Control | Ingress Tool Transfer | T1105 | Payload-style GETs from `162.216.0.163` | 🟢 Observed |
| Exfiltration | Exfiltration Over C2 Channel | T1041 | POST bodies to C2 (content not reviewed) | 🟡 Possible |
| Lateral Movement | Valid Accounts: Domain Accounts | T1078.002 | DC infected, so domain credentials at risk | ⚪ Risk, not observed |

**Legend:** 🟢 observed in evidence · 🟡 supported by external reporting or inference · ⚪ not observed.

---

## 8. Remediation Steps

### Phase 1: Contain (0–4 hours)

1. **Isolate** `10.5.28.8` and `10.5.28.229` from the network via EDR network containment or switch-port shutdown. Do **not** power off; preserve memory for forensics.
2. **Block** all IPs in Section 6.1 at the perimeter firewall, proxy and DNS/egress controls (inbound and outbound).
3. **Restrict DC egress:** deny all outbound internet traffic from domain controllers except explicit update/time allowlists.
4. **Preserve evidence:** acquire memory and disk images of both hosts; retain the PCAP and proxy/firewall logs.

### Phase 2: Eradicate & Recover (4–72 hours)

5. **Treat the domain as compromised.** Because a DC was beaconing:
   - Reset passwords for all privileged accounts (Domain Admins, Enterprise Admins, service accounts).
   - **Reset the `krbtgt` account password twice** (with replication time between resets) to invalidate forged tickets.
   - Review AD for new accounts, group membership changes, GPO modifications and scheduled tasks.
6. **Rebuild** the workstation from a known-good image. For the DC, prefer rebuild/restore from a verified clean backup; demote and re-promote if needed.
7. **Hunt enterprise-wide** for the IOCs and behaviors: other hosts contacting the IPs, the `WinHTTP loader/1.0` UA, or image-extension downloads that are PEs.
8. **Reset credentials** for any user who logged into either host during the exposure window; assume cached credentials are compromised.
9. **Check for secondary payloads** (banking trojan, ransomware staging, remote-access tools) and for lateral movement via SMB/WMI/RDP from the two hosts.

### Phase 3: Harden (1–4 weeks)

| Control | Action |
|---|---|
| Email security | Block macro-enabled Office attachments from external senders; sandbox attachments |
| Endpoint | Enable ASR rules (block Office child processes, block executable content from email); keep EDR in block mode |
| Network | Force HTTP/S through an authenticating proxy; block direct-to-IP HTTP; alert on non-browser User-Agents |
| Identity | Tiered admin model; no daily-use accounts on DCs; LAPS for local admin passwords |
| Platform | Retire or isolate Windows 7 (out of support) |
| Monitoring | Alert on any DC initiating outbound internet connections |

### Phase 4: Lessons learned
Document the initial access vector once identified, update the playbook, and run a tabletop exercise on "DC compromise" scenarios.

---

## 9. Detection Opportunities

**Suricata / Snort (example):**

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"SOC Non-browser loader UA WinHTTP loader/1.0"; \
  flow:established,to_server; http.user_agent; content:"WinHTTP loader/1.0"; \
  classtype:trojan-activity; sid:9000001; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"SOC Possible bot check-in hostname in POST URI"; \
  flow:established,to_server; http.method; content:"POST"; http.uri; \
  pcre:"/^\/[a-z0-9]+\/[A-Za-z0-9-]+_W\d+\.[0-9A-F]{16,}\//"; \
  classtype:trojan-activity; sid:9000002; rev:1;)
```

**SIEM logic (pseudo-query):**
- Source is a domain controller AND destination is external AND protocol is HTTP → **Critical alert**
- HTTP response `Content-Type: image/*` but file magic is `MZ` (PE) → **High alert**
- Destination is a bare IP in `Host` header AND User-Agent not in browser allowlist → **Medium alert**

> Tune these in a test environment before deploying; the rules above are illustrative.

---

## 10. Limitations & Confidence

| Item | Assessment |
|---|---|
| Malware family | **High confidence** Emotet-family per 59–62 VT engine consensus; secondary-payload (Trickbot-style) behavior is **inferred** |
| Host roles | Inferred from hostname strings; verify with asset records |
| Initial access | **Unknown**; email/endpoint data not available |
| POST contents | Not decoded in this report; may contain stolen data. Review via `Follow > HTTP Stream` |
| Hash completeness | Hashes truncated in source; re-derive full values |
| Second sample | Related by size/behavior; link to this PCAP not demonstrated |
| Timeline | Derived from relative offsets; time zone not stated |
| Detection dates | VirusTotal scores change over time; recheck before citing |

---

## 11. Appendix: Reproduction Filters

**Wireshark display filters**

```text
http                                          # all HTTP (26 packets)
http.request.method == "POST"                 # beacon candidates
http.user_agent contains "WinHTTP"            # loader UA
ip.addr == 10.5.28.8 && http                  # DC activity
ip.addr == 162.216.0.163                      # payload server
http.request.uri contains "/images/"          # disguised downloads
```

**Extract and hash objects**

```bash
# Wireshark: File > Export Objects > HTTP > Save All
sha256sum imgpaper.png
file imgpaper.png     # expect "PE32 executable", not "PNG image data"
```

**Capture filters (live capture, BPF)**

```text
tcp port 80
host 10.5.28.8
```

---

## 12. References

1. Wireshark User's Guide, Capture and Display Filters: https://www.wireshark.org/docs/wsug_html_chunked/
2. Wireshark Wiki, Capture Filters and BPF Syntax
3. Kali Linux Documentation, Wireshark and Network Analysis Tools
4. VirusTotal, File Hash Lookup and Multi-Engine Detection
5. MITRE ATT&CK Enterprise Matrix: https://attack.mitre.org/
