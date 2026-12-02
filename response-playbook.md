# Playbook: Compromised Cloud VM (Brute Force → Login → High CPU)

**Use when:** a cloud VM shows sustained high CPU *and* suspicious authentication (failed-login bursts, success from an unfamiliar IP, or new SSH keys/users).
**Framework:** every step is mapped to a **NIST Cybersecurity Framework 2.0** category. Phases follow NIST SP 800-61.
**Related:** [incident report IR-2026-032](incident-report.md)

---

## NIST CSF 2.0 Map at a Glance

| CSF Function | Categories used | Where in this playbook |
|---|---|---|
| **Govern (GV)** | GV.RR Roles & responsibilities · GV.PO Policy | 0. Roles, escalation |
| **Identify (ID)** | ID.AM Asset management · ID.RA Risk assessment · ID.IM Improvement | 1. Prepare, 7. Lessons learned |
| **Protect (PR)** | PR.AA Identity & access control · PR.PS Platform security · PR.DS Data security | 1. Prepare, 6. Recover (hardening) |
| **Detect (DE)** | DE.CM Continuous monitoring · DE.AE Adverse event analysis | 2. Detect & triage |
| **Respond (RS)** | RS.MA Incident management · RS.AN Incident analysis · RS.MI Mitigation · RS.CO Reporting & communication | 3. Analyze, 4. Contain, 5. Eradicate |
| **Recover (RC)** | RC.RP Recovery plan execution · RC.CO Recovery communication | 6. Recover |

---

## 0. Roles and Escalation (GV.RR)

| Role | Responsibility |
|---|---|
| Incident Commander (SOC lead) | Owns the incident, approves containment, runs comms cadence |
| SOC Analyst (Tier 1/2) | Triage, evidence collection, timeline, IOC hunting |
| Cloud/Platform Engineer | Snapshots, NSG changes, rebuild, hardening |
| Application Owner | Business impact, confirms what is "normal," approves downtime |
| Management | Approves isolation of production systems and external notification |
| Legal / Privacy | Involved if personal or regulated data may be exposed |

**Escalate to High severity** when a valid account is used from an unknown source on a production system.

---

## 1. Prepare (before an incident): ID.AM, PR.AA, PR.PS, DE.CM

- [ ] Inventory of VMs with public IPs and open management ports (22/3389) (**ID.AM**)
- [ ] SSH password auth disabled; key-only; MFA or Entra ID login for VMs (**PR.AA**)
- [ ] No public management ports: Azure Bastion or Just-in-Time VM access (**PR.PS**)
- [ ] Guest logs (Syslog auth/authpriv) and Azure Activity Log sent to Sentinel (**DE.CM**)
- [ ] NSG/VNet flow logs enabled; Defender for Servers enabled (**DE.CM**)
- [ ] Pre-built "isolation" NSG that allows only the forensic jump host (**RS.MI** readiness)
- [ ] Evidence storage account with immutability (WORM) and restricted access (**PR.DS**)
- [ ] Forensic tools staged: AVML/LiME, collection script (**RS.AN** readiness)

---

## 2. Detect and Triage (target: 15 min): DE.CM, DE.AE, RS.MA

| Step | Action | CSF |
|---|---|---|
| 2.1 | Alert fires (CPU, brute force, or Defender for Cloud). Open an incident ticket and record the alert time | DE.CM, RS.MA |
| 2.2 | Confirm the pattern: failed logins → success, source IPs, account, auth method | DE.AE |
| 2.3 | Enrich IPs (AbuseIPDB, VirusTotal, GreyNoise, ASN/geo) | DE.AE |
| 2.4 | Ask the app owner: planned job? admin travelling or on a new VPN? | DE.AE |
| 2.5 | Assign severity. Valid account + unknown source + production = **High** | RS.MA |

**Detection queries (Microsoft Sentinel / KQL)**

Brute force followed by success (DE.CM):

```kql
let window = 1h;
let failures = Syslog
  | where TimeGenerated > ago(window)
  | where Facility in ("auth", "authpriv") and SyslogMessage has "Failed password"
  | extend SrcIP = extract(@"from (\d{1,3}(?:\.\d{1,3}){3})", 1, SyslogMessage)
  | summarize Failures = count(), FirstFail = min(TimeGenerated) by Computer
  | where Failures > 20;
Syslog
| where TimeGenerated > ago(window)
| where Facility in ("auth", "authpriv") and SyslogMessage has "Accepted"
| extend User = extract(@"for (\S+) from", 1, SyslogMessage),
         SrcIP = extract(@"from (\d{1,3}(?:\.\d{1,3}){3})", 1, SyslogMessage)
| join kind=inner failures on Computer
| where TimeGenerated > FirstFail
| project TimeGenerated, Computer, User, SrcIP, Failures
```

Sustained high CPU (DE.CM):

```kql
Perf
| where ObjectName == "Processor" and CounterName == "% Processor Time" and InstanceName == "_Total"
| summarize AvgCPU = avg(CounterValue) by Computer, bin(TimeGenerated, 5m)
| where AvgCPU > 90
```

---

## 3. Analyze (scope the incident): RS.AN

**Rule: preserve before you change anything.** Collect in order of volatility.

| Step | Action | CSF |
|---|---|---|
| 3.1 | Capture volatile data: `ps auxf`, `top -b -n1`, `ss -tunap`, `who`, `last`, `/proc/<pid>/exe` | RS.AN |
| 3.2 | Capture memory (AVML) to evidence storage; record SHA-256 | RS.AN |
| 3.3 | Snapshot OS and data disks; tag `evidence=<incident-id>` | RS.AN |
| 3.4 | Hash suspicious files in `/tmp`, `/dev/shm`, `/var/tmp`, home dirs | RS.AN |
| 3.5 | Check persistence: all crontabs, systemd units, `authorized_keys`, new users, sudoers | RS.AN |
| 3.6 | Review Azure Activity Log: Run Command, extensions, NSG/key/password changes, new resources | RS.AN |
| 3.7 | Review flow logs and DNS: mining pools, C2, large outbound transfers | RS.AN |
| 3.8 | Hunt the IOCs (IPs, hashes, domains) across all subscriptions | RS.AN |
| 3.9 | Update the timeline; mark each hypothesis confirmed or ruled out | RS.AN |

**Decision point A:** Is the activity confirmed malicious?
- **No** (legitimate admin/job confirmed with evidence): close as false positive, document, tune the alert (**ID.IM**).
- **Yes, or not ruled out:** go to Contain.

---

## 4. Contain (target: within 1 hour of declaration): RS.MI

**Short-term containment** (stop the bleeding, keep evidence):

| Step | Action | CSF |
|---|---|---|
| 4.1 | Get management approval for isolation (production impact) | RS.MA |
| 4.2 | Apply the **isolation NSG**: deny all inbound/outbound except the forensic jump host | RS.MI |
| 4.3 | Block attacker IPs and mining-pool domains/IPs at the NSG/firewall | RS.MI |
| 4.4 | Disable or reset the compromised account; remove unknown SSH keys | RS.MI, PR.AA |
| 4.5 | Rotate **every secret stored on the VM** (DB passwords, storage keys, API tokens, managed identity role review) | RS.MI, PR.AA |
| 4.6 | If the identity had cloud permissions: revoke sessions, review role assignments | RS.MI |

**Do not:** delete the VM, reboot before memory capture, or "clean up" files before hashing them. Doing so destroys evidence.

**Decision point B:** Did the attacker reach the cloud control plane (Activity Log shows changes by this identity)?
- **Yes:** widen scope to the subscription, escalate to Critical, and involve the cloud owner.
- **No:** continue with VM-level eradication.

---

## 5. Eradicate: RS.MI

| Step | Action | CSF |
|---|---|---|
| 5.1 | Do not trust a "cleaned" VM. **Plan a rebuild** from a known-good, patched image | RS.MI |
| 5.2 | Remove all persistence found in 3.5 from any system that cannot be rebuilt immediately | RS.MI |
| 5.3 | Confirm no other VM shows the same IOCs (from hunt 3.8) | RS.AN |
| 5.4 | Fix the root cause: disable SSH password auth, remove public IP, enable JIT/Bastion | PR.AA, PR.PS |

---

## 6. Recover: RC.RP, RC.CO

| Step | Action | CSF |
|---|---|---|
| 6.1 | Deploy the new VM from the hardened golden image (key-only SSH, no public IP, Defender enabled) | RC.RP, PR.PS |
| 6.2 | Restore app data from the **last backup taken before 01:50 UTC**; verify integrity | RC.RP, PR.DS |
| 6.3 | Deploy with **new** secrets (from 4.5); never reuse old ones | RC.RP |
| 6.4 | Validate: app owner sign-off, CPU baseline normal, no outbound to IOC list | RC.RP |
| 6.5 | Heightened monitoring for 30 days: brute-force rule, CPU rule, IOC watchlist | DE.CM |
| 6.6 | Communicate restoration to stakeholders with a summary of what changed | RC.CO |
| 6.7 | Keep the old disks/snapshots as evidence per retention policy; then decommission the old VM | RC.RP |

---

## 7. Communicate Throughout: RS.CO

| Audience | When | What |
|---|---|---|
| SOC lead / Incident Commander | Immediately on declaration | Severity, asset, initial facts |
| App owner + management | Within 1 hour, then every 4 hours | Impact, decisions needed, ETA |
| Legal / Privacy | If personal or regulated data could be exposed | Facts known, data types, timeline |
| Cloud provider | If abuse of their infrastructure or needed for logs | Ticket with IOCs |

Keep messages factual: separate **confirmed** facts from **suspected** ones.

---

## 8. Lessons Learned (within 5 working days): ID.IM

- What was the detection gap? (Here: ~4.5 h from login to alert.)
- Which controls would have prevented it? (Password auth, public SSH.)
- Which steps in this playbook were slow or unclear? Update them.
- Track each action item to an owner and a due date.

---

## Quick Checklist

- [ ] Ticket opened, severity set
- [ ] Owner contacted, legitimate activity ruled out
- [ ] Volatile data + memory captured and hashed
- [ ] Disk snapshots taken and tagged
- [ ] Isolation NSG applied (with approval)
- [ ] Account disabled, keys removed, all VM secrets rotated
- [ ] Control-plane activity reviewed
- [ ] IOCs hunted across environment
- [ ] VM rebuilt from hardened image, data restored from clean backup
- [ ] 30-day monitoring in place
- [ ] Lessons-learned review done, playbook updated
