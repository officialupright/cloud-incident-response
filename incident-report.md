# Incident Report: Suspected Compromise of Cloud VM `vm-app-prod-01`

| Field | Value |
|---|---|
| Incident ID | IR-2026-032 |
| Classification | Suspected unauthorized access + resource hijacking (unconfirmed) |
| Severity | **High** (internet-exposed production VM, valid account used from unknown source) |
| Status | **Open: analysis in progress, containment recommended** |
| Affected asset | `vm-app-prod-01` (Linux VM, Azure, public IP, SSH exposed) |
| Prepared by | Ifeanyi Solomon Uneze, SOC Analyst |
| Frameworks | NIST CSF 2.0 · NIST SP 800-61 · MITRE ATT&CK |

> **Scenario note:** this is a scenario-based exercise. Timestamps, IP addresses (RFC 5737 documentation ranges) and counts are illustrative and are marked as *observed* (given in the scenario) or *hypothesis* (to be confirmed with the evidence in Section 5).

---

## 1. Executive Summary

A production cloud VM has shown **sustained high CPU usage** starting shortly after a burst of **failed logins** followed by a **successful login from an unfamiliar IP address**. The sequence matches a common attack pattern: an attacker guesses or reuses a password, logs in with a valid account, and installs a **cryptocurrency miner** that consumes CPU (MITRE ATT&CK T1496, Resource Hijacking).

**The cause is not yet confirmed.** A legitimate explanation (an administrator on a new network plus a heavy scheduled job) has not been ruled out. Because a valid account may be in the hands of an attacker, the recommended action is to **preserve evidence first, then isolate the VM** while the investigation continues. No data exfiltration has been observed so far, but it has not been ruled out.

**Decisions needed from management:** approve network isolation of the VM (brief service impact), and approve rotation of the affected account's credentials.

---

## 2. Scope

| In scope | Out of scope (for now) |
|---|---|
| `vm-app-prod-01`, its disks, NIC/NSG and public IP | Other VMs in the subscription (scoped in if indicators are found) |
| The `azureuser` account and any SSH keys on the VM | End-user workstations |
| Azure control-plane activity on the resource group | Application source code review |

---

## 3. Incident Timeline (UTC)

| # | Time (UTC) | Event | Source | Status |
|---|---|---|---|---|
| 1 | 2026-11-24 01:12 | Burst of failed SSH logins begins from `203.0.113.45` against `root`, `admin`, `ubuntu`, `azureuser` | `/var/log/auth.log` | Observed |
| 2 | 01:12 to 01:49 | ~1,800 failed attempts in 37 min (≈ 49/min), typical of automated brute force (T1110.001) | `auth.log`, Sentinel `Syslog` | Observed (count illustrative) |
| 3 | 01:50 | **Successful login** as `azureuser` (password auth) from `198.51.100.23`, an address never seen for this account, different ASN and country | `auth.log` | Observed |
| 4 | 01:52 | Remote file download to `/tmp` (`curl`/`wget`), `chmod +x`, execution (T1105, T1059.004) | Bash history, auditd, Defender for Cloud | Hypothesis |
| 5 | 01:55 | Persistence created: new cron entry and/or SSH key added to `authorized_keys` (T1053.003, T1098.004) | `crontab -l`, `~/.ssh/` | Hypothesis |
| 6 | 01:58 | **CPU rises above 95% and stays there** | Azure Monitor metrics | Observed |
| 7 | 02:05 | Outbound connections to a mining pool (e.g. TCP 3333/4444, Stratum protocol) | NSG / VNet flow logs, DNS | Hypothesis |
| 8 | 06:30 | CPU threshold alert fires and is routed to the SOC queue | Azure Monitor alert | Observed |
| 9 | 06:45 | Analyst triage begins; failed-then-success login pattern identified | Sentinel | Observed |
| 10 | 07:10 | Incident declared, severity High; evidence preservation and isolation recommended | IR ticket | Observed |

**Key gap:** about **4.5 hours** between suspected compromise (01:50) and detection (06:30). Alerting on brute force *followed by* success would have cut this to minutes (see Section 8).

---

## 4. Analysis: Competing Hypotheses

| Hypothesis | Supporting | Against / unknown | Test to confirm or rule out |
|---|---|---|---|
| **H1. Brute force + cryptominer** (most likely) | Failed-then-success pattern; unfamiliar source; CPU pegged right after login | Mining process and pool traffic not yet confirmed | Process list, binary hash, flow logs to known pools |
| H2. Attacker access, CPU from other malware (botnet, DDoS agent, scanner) | Same access pattern | Would also show high outbound traffic to many hosts | Flow log fan-out, process tree, Defender alerts |
| H3. Legitimate admin from new network + heavy job | Account is a real admin account | Failed logins against `root`/`admin` don't fit a human | Ask VM owner; check change tickets and scheduled jobs |
| H4. Application bug or traffic spike causing CPU | CPU spikes do happen | Timing right after an unknown login is a strong coincidence | App logs, request rate, top CPU process |

The failures and the success come from **different IPs**. That fits a distributed brute force, or a password that was guessed or leaked and then used from attacker infrastructure. Both are treated as account compromise until disproved.

---

## 5. Evidence to Request

Collected in **order of volatility** (most volatile first). Nothing is shut down or deleted before steps 1 to 3 are done.

| # | Evidence | Why it matters | How to collect (Azure) | AWS equivalent |
|---|---|---|---|---|
| 1 | **Running processes, network connections, logged-in users** | Shows what is using the CPU and who is connected; lost on reboot | `ps auxf`, `top -b -n1`, `ss -tunap`, `who`, `last` via Run Command or Bastion | SSM Run Command |
| 2 | **Memory image** | Fileless malware, decrypted configs, mining pool/wallet | AVML or LiME to an evidence storage account | Same tools via SSM |
| 3 | **OS and data disk snapshots** | Forensic copy before any cleanup | `az snapshot create` (tag `evidence=IR-2026-032`) | EBS snapshot |
| 4 | **Suspicious binaries + SHA-256 hashes** | Identify miner/malware family; IOC for hunting | `sha256sum /tmp/* /dev/shm/*`, `/proc/<pid>/exe` | Same |
| 5 | Guest auth logs | Exact failed/success attempts, usernames, auth method | `/var/log/auth.log` or `/var/log/secure`; Sentinel `Syslog` | CloudWatch Logs agent |
| 6 | Persistence locations | Attacker re-entry paths | `crontab -l` (all users), `/etc/cron*`, `systemctl list-units`, `~/.ssh/authorized_keys`, `/etc/passwd`, `/etc/sudoers` | Same |
| 7 | Shell history and auditd | Commands the attacker ran | `~/.bash_history`, `/var/log/audit/audit.log` | Same |
| 8 | **NSG / VNet flow logs** | Outbound to mining pools, C2, exfiltration volume | Network Watcher flow logs, Traffic Analytics | VPC Flow Logs |
| 9 | DNS query logs | Pool/C2 domains resolved | Azure DNS / resolver logs, Sentinel | Route 53 Resolver logs |
| 10 | **Azure Activity Log** (control plane) | Did the attacker touch the cloud account? NSG changes, Run Command, extensions, password/key resets, new VMs | Activity Log → Sentinel `AzureActivity` | CloudTrail |
| 11 | Entra ID sign-in and audit logs | Same identity used for portal/CLI access? | Entra ID → Sign-in logs | CloudTrail `ConsoleLogin`, IAM |
| 12 | Defender for Cloud alerts | Built-in miner/brute-force detections | Defender for Cloud → Security alerts | GuardDuty |
| 13 | Azure Monitor metrics (CPU, network out, disk) | Confirms exact start time and scale | Metrics export, 1-min granularity | CloudWatch metrics |
| 14 | Threat intel on IPs and hashes | Known scanner, Tor, VPS provider, known miner | AbuseIPDB, VirusTotal, GreyNoise | Same |
| 15 | Business context | Rules H3/H4 in or out | Owner interview, change tickets, job schedule | Same |
| 16 | Billing / cost anomaly data | Financial impact; other hijacked resources | Cost Management | Cost Explorer |

**Chain of custody:** each item is hashed on collection and logged (who, when, where stored). Evidence storage is a separate, locked-down storage account with immutability enabled.

---

## 6. MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Credential Access | T1110.001 Brute Force: Password Guessing | ~1,800 failed SSH logins |
| Initial Access / Persistence | T1078 Valid Accounts | Successful `azureuser` login from unknown IP |
| Execution | T1059.004 Unix Shell | *Hypothesis:* shell commands after login |
| Command and Control | T1105 Ingress Tool Transfer | *Hypothesis:* `curl`/`wget` of miner |
| Persistence | T1053.003 Cron · T1098.004 SSH Authorized Keys | *Hypothesis:* to be checked |
| Defense Evasion | T1036 Masquerading | *Hypothesis:* miners often named like system processes (`kworker`, `systemd-*`) |
| Impact | T1496 Resource Hijacking | Sustained CPU > 95% |

---

## 7. Impact Assessment (current)

| Area | Assessment |
|---|---|
| Availability | Degraded: application response slower while CPU is saturated |
| Confidentiality | **Unknown.** The attacker had shell access as an admin user; secrets on the VM (app config, keys, tokens) must be treated as exposed |
| Integrity | Unknown: system files and app may have been modified |
| Financial | Increased compute cost; possible abuse of cloud credentials if any were stored on the VM |
| Compliance | Depends on data held; escalate to legal/privacy if personal data was on the VM |

---

## 8. Root Cause (preliminary) and Recommendations

**Likely root cause:** SSH exposed to the internet on a public IP, with **password authentication enabled**, no MFA/JIT and no alert on "many failures then success."

| Priority | Recommendation | NIST CSF 2.0 |
|---|---|---|
| Immediate | Preserve evidence, then isolate the VM (see playbook) | RS.MI |
| Immediate | Reset `azureuser` credentials, remove unknown SSH keys, rotate any secrets stored on the VM | PR.AA, RS.MI |
| Short term | **Disable SSH password auth**; key-only login; remove public IP and use Azure Bastion or Just-in-Time access | PR.AA, PR.PS |
| Short term | Sentinel rule: brute force followed by success from same/new IP (KQL in playbook) | DE.CM, DE.AE |
| Short term | Alert on CPU > 90% for 15 min *plus* new outbound connections on mining ports | DE.CM |
| Medium term | Rebuild from a hardened golden image; enable Defender for Servers on all VMs | PR.PS, RC.RP |
| Medium term | Asset inventory of all internet-exposed management ports | ID.AM, ID.RA |
| Ongoing | Lessons-learned review; update this playbook | ID.IM |

---

## 9. Next Steps

1. Approve isolation and credential reset (management decision).
2. Collect evidence items 1 to 4 before any change to the VM.
3. Confirm or rule out hypotheses H1 to H4; update the timeline from *hypothesis* to *confirmed*.
4. Hunt for the same IOCs (IPs, hashes, pool domains) across all subscriptions.
5. Execute containment and recovery per the [response playbook](response-playbook.md).
