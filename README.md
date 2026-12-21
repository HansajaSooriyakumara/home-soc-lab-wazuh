# Home SOC Lab with Wazuh

A virtual Security Operations Center built on VirtualBox. It collects logs from Linux endpoints into the Wazuh SIEM, detects suspicious activity with built-in and custom rules mapped to MITRE ATT&CK, and tests those detections with simulated attacks from Kali Linux.

**Why I built it:** to practice the daily work of a SOC analyst intern: monitoring SIEM alerts, reviewing authentication and system logs, triaging and escalating events, tuning detection rules, and documenting findings.

> Everything here ran in an isolated lab network. Attacks were only run against my own VMs.

## Architecture

![Lab architecture](docs/architecture.svg)

| VM | Role | OS | Resources | IP |
|---|---|---|---|---|
| UbuntuServer | Wazuh server (manager, indexer, dashboard) | Ubuntu 22.04 LTS | 4 vCPU, 8 GB RAM | 192.168.56.10 |
| debian | Monitored endpoint and SSH target (`debian-victim`) | Debian | 2 GB RAM | 192.168.56.60 |
| ubuntu-desktop | Optional second monitored endpoint | Ubuntu Desktop | 3-4 GB RAM | 192.168.56.30 |
| kali | Attacker (Nmap, Hydra) | Kali Linux | 2-4 GB RAM | 192.168.56.40 |
| Windows host | Dashboard access over HTTPS and SSH to the server | Windows | n/a | 192.168.56.1 |

**Network design:** every VM has two adapters. Adapter 1 is NAT for internet access (package installs). Adapter 2 is a single VirtualBox host-only network, `192.168.56.0/24`, with DHCP disabled and static IPs, so lab traffic stays isolated from my real network. Agents talk to the manager on port 1514 (events) and 1515 (enrollment).

## Setup summary

1. Created the VMs in VirtualBox and attached both adapters.
2. Set static IPs on the host-only adapter (netplan on Ubuntu Server, NetworkManager on Debian).
3. Installed the Wazuh all-in-one stack on the server with the official installation assistant.
4. Enrolled the Debian endpoint with the dashboard's *Deploy new agent* wizard.
5. Installed `rsyslog` on Debian so `/var/log/auth.log` exists for SSH and sudo detections.
6. Wrote custom rules, tested them with `wazuh-logtest`, and built a dashboard.

![Agents active](docs/01-agents-active.png)

## Baseline events I generated and studied

I ran common administrative actions on the Debian endpoint and recorded how Wazuh classified each one.

| Action on debian | Rule ID | Description | Level |
|---|---|---|---|
| `sudo -i` | 5402 | Successful sudo to ROOT executed | 3 |
| Session opened / closed | 5501 / 5502 | PAM: Login session opened / closed | 3 |
| `adduser testuser` | 5901 / 5902 | New group / New user added to the system | 8 |
| User info set during adduser | 5904 | Information from the user was changed | 8 |
| Password set | 5555 | PAM: User changed password | 3 |
| SSH login with an unknown user | 5710 | sshd: Attempt to login using a non-existent user | 5 |
| Failed login | 5503 | PAM: User login failed | 5 |
| VirtualBox USB device events | 81101 / 81102 | Attached USB Storage / USB device disconnected | 3 |

![Events table](docs/02-events-table.png)

**Observations**
- Sudo to root is only level 3 by default, so it is easy to miss in a busy queue. I wrote a custom rule to raise it.
- The USB storage alerts are **false positives** caused by VirtualBox's virtual USB controller, not real devices. Recognizing this kind of noise is part of triage.

## Custom detection rules

Defined in [`rules/local_rules.xml`](rules/local_rules.xml):

```xml
<group name="local,lab,">

  <rule id="100100" level="10">
    <if_sid>5402</if_sid>
    <description>Lab: sudo to root executed</description>
    <mitre><id>T1548.003</id></mitre>
  </rule>

  <rule id="100101" level="10">
    <if_sid>5902</if_sid>
    <description>Lab: new local user account created</description>
    <mitre><id>T1136.001</id></mitre>
  </rule>

  <rule id="100102" level="12" frequency="4" timeframe="60">
    <if_matched_sid>5710</if_matched_sid>
    <same_source_ip />
    <description>Lab: repeated SSH login attempts with invalid users from same source</description>
    <mitre><id>T1110</id></mitre>
  </rule>

</group>
```

| Rule | Detects | Why | MITRE |
|---|---|---|---|
| 100100 | `sudo` to root | Privilege escalation should be visible, not buried at level 3 | T1548.003 |
| 100101 | New local account | Attackers create accounts for persistence | T1136.001 |
| 100102 | 4+ invalid-user SSH attempts from one IP in 60 s | Catches password guessing earlier than the default brute-force rule | T1110 |

**Testing:** before restarting the manager I validated each rule with `/var/ossec/bin/wazuh-logtest` using real lines from `/var/log/auth.log`, then triggered the real events and confirmed they fired.

![logtest output](docs/04-logtest-output.png)
![Custom rules firing](docs/03-custom-rules-firing.png)

## Attack simulation and detection

From Kali against the Debian endpoint:

```bash
nmap -sS -p 1-1000 192.168.56.60
hydra -l fakeuser -P <wordlist> ssh://192.168.56.60 -t 4 -I
```

### Incident summary (Hydra SSH brute force)

| Field | Detail |
|---|---|
| Date / time | 2026-12-21, 15:51:52 to 15:51:59 (Hydra run, 5 password attempts) |
| Source | 192.168.56.40 (Kali) |
| Target | 192.168.56.60 (debian-victim), SSH on port 22 |
| Detected by | Rules 5710 (per attempt) and custom rule 100102 (repeated attempts) |
| MITRE technique | T1110 Brute Force |
| Severity | Level 5 (5710), level 12 (100102) |
| Outcome | Hydra reported 0 valid passwords found; no successful login |
| Analyst response (real SOC) | Confirm the source, check for any successful login, block the source IP, escalate if a login succeeded, record in the ticket |

### Detection coverage

| Activity | Detected? | Notes |
|---|---|---|
| Hydra SSH brute force | Yes | 5710 on each invalid-user attempt, then 100102 (level 12) once 4 attempts from one source landed within 60 s |
| Nmap SYN scan (ports 1-1000) | No | No alert on debian-victim. Visibility gap: see below. |
| New user created | Yes | 5901 / 5902 / 100101 |
| sudo to root | Yes | 5402 / 100100 |

![Attack commands run from Kali](docs/07-attack-commands.png)

![Hydra detection in Wazuh](docs/06-hydra-detection.png)

### Finding: port scans are not visible

The Nmap SYN scan (`nmap -sS -p 1-1000 192.168.56.60`) produced **no alerts** in Wazuh. A SYN scan sends half-open connections that never complete, so `sshd` and the other services write nothing to the host logs the Wazuh agent reads. The agent has no network visibility on its own. The scan ran at 15:52 (port 22 open, finished in 0.32 s), and the newest `debian-victim` event in the following period is the last Hydra alert at 15:51:59, so the scan produced nothing.

**Impact:** reconnaissance against the endpoint goes unnoticed until an attacker acts on the results, for example with the brute-force attempt that was detected.

**Recommendation:** add a network sensor such as Suricata (or Zeek) on the lab network and forward its alerts to Wazuh, or enable host firewall logging (for example with `iptables`/`nftables` LOG rules) and collect it with the agent.

## Dashboard

I built a `SOC Lab Overview` dashboard with: alerts over time, top rule descriptions, alerts by severity, top agents, MITRE ATT&CK techniques, and a saved search for my custom rules.

![Dashboard](docs/05-dashboard.png)

### Additional evidence

Rules loaded from `local_rules.xml`:

![Rules loaded](docs/08-rules-loaded.png)

Threat Hunting overview, with MITRE ATT&CK techniques (Valid Accounts, Password Guessing, Brute Force, Sudo and Sudo Caching):

![Threat Hunting overview](docs/09-threat-hunting-overview.png)

**Note on level 12 alerts:** the severity chart shows more level 12 alerts than my rule 100102 produced. The rest come from Wazuh's built-in rule 40101 ("System user successfully logged to the system") on the Wazuh server, triggered by my own admin logins. When analyzing the victim I filtered by `agent.name:debian-victim` to separate the two.

## Problems I hit and how I fixed them

| Problem | Cause | Fix |
|---|---|---|
| `syntax error near unexpected token` when running the Wazuh installer | The generic `4.x` download URL returned an XML error page, not the script | Used the versioned URL from the current Wazuh quickstart and checked the first lines of the file before running it |
| `ssh: Connection refused` from the host | OpenSSH server was not installed on the VM | Installed `openssh-server` and enabled the service |
| `needrestart` prompt after upgrades | Normal behavior after package updates | Accepted the defaults and rebooted |
| VM had no IPv4 address on either adapter (Debian) | NetworkManager had no connection profiles for the interfaces | Created `nmcli` profiles: DHCP on the NAT adapter, static IP on the host-only adapter |
| Overlapping host-only networks in VirtualBox | Duplicate adapters on the same subnet, and the host address set to .10 (the server's IP) | Kept one host-only network with host address 192.168.56.1 |
| Dashboard chart showed each timestamp as a separate series | Used a Terms split on `timestamp` instead of a Date Histogram | Rebuilt the chart with a Date Histogram on the X-axis |
| `/var/log/auth.log` missing on Debian | Debian logs to the journal by default | Installed `rsyslog` |
| Windows 10 VM unreliable | Performance and stability issues in my setup | Switched to Linux endpoints, which cover SSH, sudo, and account-change detections |

## What I learned

- How a SIEM pipeline works end to end: agent, manager, rules, indexer, dashboard.
- How to read alert metadata (rule ID, level, MITRE tag) to triage quickly, and how to recognize noise.
- How to write, test, and tune detection rules, and why testing with `wazuh-logtest` before deploying matters.
- That simulated attacks reveal visibility gaps, not only successful detections.

## Next steps

- Add the Ubuntu Desktop and Kali endpoints as agents.
- Add Suricata for network-level detection of scans.
- Add a Windows endpoint with Sysmon for process-level detections.
- Forward threat intelligence feeds and enrich alerts.

## Repository layout

```
.
├── README.md
├── docs/
│   ├── architecture.svg
│   ├── 01-agents-active.png
│   ├── 02-events-table.png
│   ├── 03-custom-rules-firing.png
│   ├── 04-logtest-output.png
│   ├── 05-dashboard.png
│   ├── 06-hydra-detection.png
│   ├── 07-attack-commands.png
│   ├── 08-rules-loaded.png
│   └── 09-threat-hunting-overview.png
└── rules/
    └── local_rules.xml
```

## Tools

VirtualBox, Wazuh, Ubuntu Server 22.04, Debian, Kali Linux, Nmap, Hydra, MITRE ATT&CK, draw.io.
