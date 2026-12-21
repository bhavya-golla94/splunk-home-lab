# Splunk Home SOC Lab – Windows Log Monitoring with Universal Forwarder

A home Security Operations Center (SOC) lab where I built a **Splunk Enterprise server on an Ubuntu virtual machine running in Oracle VirtualBox** and used the **Splunk Universal Forwarder** to send Windows Event Logs from my laptop to it. I then wrote SPL searches to detect security events such as failed logins, privileged logons and unauthorized account creation.

| Component | Details |
|---|---|
| Hypervisor | Oracle VirtualBox |
| SIEM server | Ubuntu Server 26.04 LTS VM – 4 GB RAM, 2 vCPU, 50 GB disk |
| SIEM | Splunk Enterprise 10.6.2.5 (60-day trial, then Free license) |
| Log source | Windows 11 laptop with Splunk Universal Forwarder |
| Add-on | Splunk Add-on for Microsoft Windows 12.0.0 |
| Network | NAT adapter (internet) + Host-only adapter (lab network 192.168.56.0/24) |
| Server IP | 192.168.56.10 (static) |
| Ports | 22 (SSH), 8000 (Splunk Web), 9997 (forwarder receiving) |
| Index | `windows` |

splunkhomepage

![splunk-home](screenshots/01-splunk-home.png)

---

## Setup summary

### 1. Ubuntu Server VM
- Created the VM in VirtualBox with two network adapters: **NAT** for internet access and **Host-only** for the lab network.
- Installed Ubuntu Server and set a **static IP (192.168.56.10/24)** on the host-only interface during installation.
- Enabled OpenSSH so I could manage the server from my laptop over SSH.

### 2. Splunk Enterprise on Ubuntu
```bash
cd ~
wget -O splunk-10.6.2.5-linux-amd64.deb "<download link from splunk.com>"
sudo dpkg -i splunk-10.6.2.5-*.deb

# Run Splunk as a dedicated, non-root service user
sudo chown -R splunk:splunk /opt/splunk
sudo -u splunk /opt/splunk/bin/splunk start --accept-license

# Start Splunk automatically on boot
sudo -u splunk /opt/splunk/bin/splunk stop
sudo /opt/splunk/bin/splunk enable boot-start -systemd-managed 1 -user splunk
sudo systemctl start Splunkd

# Firewall
sudo ufw allow 22/tcp
sudo ufw allow 8000/tcp
sudo ufw allow 9997/tcp
sudo ufw enable
```
Splunk Running page

![ubuntu-splunk-status](screenshots/02-ubuntu-splunk-status.png)

### 3. Splunk configuration
- **Settings → Forwarding and receiving → Configure receiving:** enabled port **9997**.
- **Settings → Indexes:** created the `windows` index.
- Installed the **Splunk Add-on for Microsoft Windows** to parse Windows events into fields.

Receving port-9997

![receving-9997](screenshots/03-receving-9997.png)

Indexes

![indexes](screenshots/04-indexes.png)

### 4. Universal Forwarder on the Windows laptop
- Installed the Universal Forwarder and pointed it to the receiving indexer `192.168.56.10:9997`.
- Set the **SplunkForwarder** service to run as **Local System** so it can read the Security log.
- Configured the logs to collect in `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`:

```ini
[WinEventLog://Security]
index = windows
disabled = 0

[WinEventLog://System]
index = windows
disabled = 0

[WinEventLog://Application]
index = windows
disabled = 0
```

### 5. Verifying data ingestion
```spl
index=windows | stats count by host, source
```
Forwarder-Data

![forwarder-data](screenshots/05-forwarder-data.png)

---

## Detections (SPL)

### 1. Failed login attempts – possible brute force (Event ID 4625)
```spl
index=windows source="WinEventLog:Security" EventCode=4625
| stats count by host, Account_Name
| where count >= 3
```
**Test:** Locked the screen and entered a wrong password several times.

Failed-logins

![failed-logins](screenshots/06-failed-logins.png)

### 2. Successful and privileged logons (Event IDs 4624, 4672)
```spl
index=windows source="WinEventLog:Security" EventCode IN (4624, 4672)
| stats count by EventCode, Account_Name
```
4672 ("special privileges assigned") appears alongside 4624 when an admin-level account logs on, which makes it useful for tracking privileged access.
![privileged-logons](screenshots/14-privileged-logons.png)

### 3. User account created, added to Administrators, deleted (Event IDs 4720, 4732, 4726)
```spl
index=windows source="WinEventLog:Security" EventCode IN (4720, 4732, 4726)
| table _time, EventCode, Account_Name, Group_Name
```
**Test** (PowerShell as Administrator):
```powershell
net user testuser P@ssw0rd123! /add
net localgroup administrators testuser /add
net user testuser /delete
```
This simulates an attacker creating a backdoor admin account (persistence).

User Creation

![user-creation](screenshots/07-user-creation.png)

### 4. Security log cleared (Event ID 1102)
```spl
index=windows source="WinEventLog:Security" EventCode=1102
```
Attackers often clear logs to hide their activity.

### Key Windows Security Event IDs
| Event ID | Meaning |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4672 | Special (admin) privileges assigned to a new logon |
| 4720 | User account created |
| 4726 | User account deleted |
| 4732 | Member added to a security-enabled local group |
| 1102 | Security audit log cleared |

## SOC dashboard

A Splunk **Dashboard Studio** dashboard that summarises Windows security activity from the lab:

| Panel | Type | What it shows |
|---|---|---|
| Total security events (24h) | Single value | Volume of Security log events |
| Failed logins (4625) | Single value | Count of failed logons, highlighted in red |
| Failed logins over time | Line chart | When failed logons happen (spikes = possible brute force) |
| Top accounts with failed logins | Bar chart | Which accounts are being targeted |
| Account changes (4720 / 4732 / 4726) | Table | User creation, admin group changes and deletion |
| Events by log source | Pie chart | Split between Security, System and Application logs |

![soc-dashboard](screenshots/15-soc-dashboard.png)

## Problems I solved

| Problem | Root cause | Fix |
|---|---|---|
| Forwarder was connected, but no events appeared in `index=windows` | Splunk's internal log showed *"Received event for unconfigured/disabled/deleted index=windows … Dropping them"*. The index didn't exist on the server. | Found it by searching `index=_internal`, then created the `windows` index |
| Splunk download failed with *"Disk quota exceeded"* | Ubuntu 26.04 mounts `/tmp` as a small RAM-based tmpfs, and the 1.5 GB installer didn't fit | Downloaded to the home directory instead |
| Splunk refused to start with `sudo` | Running Splunk as root is deprecated in Splunk 10 | Ran it as the dedicated `splunk` service user and set up systemd boot-start (least privilege) |
| VirtualBox only showed Adapter 1 | The Settings window was in Basic mode | Switched to Expert mode and added a Host-only adapter |
| Security events were not readable by the forwarder | The forwarder's default low-privilege service account can't read the Security log | Changed the SplunkForwarder service to Local System |
| All Windows logs appeared under one sourcetype | The newer Windows add-on uses `WinEventLog` as the sourcetype for every log | Used the `source` field (`WinEventLog:Security`, etc.) to separate the logs |
| Splunk health indicator was red (IOWait) | The VM's virtual disk shares the laptop's physical disk, so I/O wait is higher than on a dedicated server | Adjusted the IOWait health check for the lab |
| Security warning: empty `allowedDomainList` | No restriction on where Splunk can email search results | Restricted email alert domains to prevent data being emailed to unauthorized domains |
| VM kernel showed `soft lockup` warnings | The host paused the VM (laptop sleep) | Shut down the VM cleanly before closing the laptop |

 Troubleshooting
 
![index-error](screenshots/08-index-error.png)
*Splunk's internal log showing Windows events being dropped because the `windows` index did not exist on the indexer, which was the root cause of the missing data.*

---

## What I learned
- Building a two-tier Splunk architecture (forwarder → indexer), as used in real SOC environments
- Installing and hardening Splunk Enterprise on Linux (non-root service user, systemd, firewall)
- VirtualBox networking (NAT vs Host-only) and static IP configuration
- Configuring the Universal Forwarder and `inputs.conf` for Windows Event Logs
- Writing SPL with `stats`, `table`, `where` and `IN` to detect suspicious activity
- Troubleshooting data ingestion using Splunk's own internal logs
