Sysmon + Splunk – Endpoint Detection

This module extends my Splunk Home SOC Lab with Sysmon (System Monitor), so Splunk sees what runs on the endpoint, not just who logs in. Built-in Windows logs show logons and account changes; Sysmon adds process creation with full command lines, network connections, DNS queries, file creation and registry changes.


### Architecture

| Component | Details |
|---|---|
| Endpoint | Windows 11 laptop (DESKTOP-2VBARJN) |
| Sysmon | Sysmon64 (Microsoft Sysinternals) with the SwiftOnSecurity sysmonconfig-export.xml configuration |
| Forwarder | Splunk Universal Forwarder, sending the Sysmon Operational log over TCP 9997 |
| SIEM | Splunk Enterprise on an Ubuntu Server VM (192.168.56.10) |
| Add-on | Splunk Add-on for Sysmon (parses Image, CommandLine, ParentImage, User and other fields) |
| Index | sysmon |

Setup
1. Install Sysmon (PowerShell as Administrator)
powershell
cd C:\Tools\Sysmon
.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
Get-Service Sysmon64

Sysmon installed

2. Prepare Splunk
Created the sysmon index (Settings → Indexes → New Index) before sending data, so no events were dropped.
Installed the Splunk Add-on for Sysmon.
3. Forward the Sysmon log

Added to C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf:

ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
index = sysmon
renderXml = true
disabled = 0

Then restarted the forwarder:

powershell
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" restart
4. Verify ingestion
spl
index=sysmon | stats count by EventCode

Sysmon data in Splunk

## Sysmon Event IDs collected

| EventCode | Meaning | Why it matters in a SOC |
|---|---|---|
| 1 | Process created | Full command line and parent process: the core of endpoint investigations |
| 3 | Network connection | Which program connected to which IP and port (possible C2 traffic) |
| 5 | Process terminated | Process lifetime |
| 11 | File created | Files dropped to disk (malware, scripts) |
| 12 / 13 | Registry key created/deleted / value set | Persistence such as Run keys |
| 22 | DNS query | Which domains each program looked up |

Detection 1: Encoded PowerShell

Attackers hide commands by Base64-encoding them with powershell -EncodedCommand.

MITRE ATT&CK: T1059.001 (PowerShell), T1027 (Obfuscated Files or Information)

Test (harmless – the encoded text is whoami)
powershell
powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA
Detection search
spl
index=sysmon EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
(CommandLine="*-EncodedCommand*" OR CommandLine="* -enc *" OR CommandLine="* -e *" OR CommandLine="* -ec *")
| table _time, User, ParentImage, Image, CommandLine
| sort -_time

Encoded PowerShell detection

Tuning

The first version of the search (CommandLine="*-enc*") returned 32 events, 31 of them false positives from a desktop application whose normal startup options contained the letters "-enc". Restricting the search to powershell.exe / pwsh.exe and matching only real command-line switches left just the true positive.

Investigation

The detection showed a Base64 string in the command line, so I decoded it in CyberChef:

Input: dwBoAG8AYQBtAGkA
From Base64: the output shows each letter followed by a NUL byte (w.h.o.a.m.i.), because PowerShell encodes text as UTF-16LE (2 bytes per character)
Decode text → UTF-16LE (1200): reveals the hidden command: whoami

whoami is a common attacker reconnaissance command (MITRE ATT&CK T1033) used to check which account they are running as.

CyberChef decode

Problems I solved
Problem	Root cause	Fix
index=sysmon showed no results for "Last 24 hours", but data appeared with "All time"	The Ubuntu VM's clock had fallen about 2.5 days behind after the laptop slept, so "Last 24 hours" searched the wrong days	Set the time zone to Asia/Kolkata and resynced the clock with sudo chronyc makestep (Ubuntu 26.04 uses chrony, not systemd-timesyncd)
Encoded PowerShell search returned 31 false positives	The search matched "-enc" anywhere in any process's command line	Limited it to PowerShell images and real command-line switches
