<h1 align="center">☁️ Cloud Incident Response: Compromised VM</h1>

<p align="center">
  <img src="https://img.shields.io/badge/Framework-NIST%20CSF%202.0-1F6FEB?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Process-NIST%20SP%20800--61-2E8B57?style=for-the-badge" />
  <img src="https://img.shields.io/badge/MITRE-ATT%26CK-C8102E?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Cloud-Azure%20%7C%20AWS-0078D4?style=for-the-badge" />
</p>

<p align="center"><b>A cloud VM is pinned at high CPU after a burst of failed logins and a successful login from an unfamiliar address.<br/>The cause is not confirmed. This project works the incident end to end, the way a SOC analyst would.</b></p>

---

## 🎯 The Scenario

> A cloud virtual machine has sustained high CPU usage following failed logins and a successful login from an unfamiliar address. The cause has not been confirmed.

**Task:** build an incident timeline, identify the evidence to request, and prepare a containment and recovery playbook mapped to the NIST Cybersecurity Framework.

## 📦 Deliverables

| Deliverable | What's inside |
|---|---|
| 📄 **[Incident Report](incident-report.md)** | Executive summary, UTC timeline (observed vs. hypothesis), competing hypotheses, 16-item evidence request in order of volatility (Azure + AWS), MITRE ATT&CK mapping, impact, root cause and recommendations |
| 📘 **[Response Playbook](response-playbook.md)** | Step-by-step containment, eradication and recovery, **every step mapped to a NIST CSF 2.0 category**, roles, decision points, Sentinel KQL detections and a checklist |
| 🖥️ **[Briefing Presentation](https://officialupright.github.io/cloud-incident-response/briefing.html)** | 8-slide management briefing: situation, timeline, known vs. unknown, evidence, plan, decisions needed. Source: [`briefing.html`](briefing.html) (arrow keys to navigate, prints to PDF) |

## 🧭 Approach

```
 TRIAGE  →  PRESERVE EVIDENCE  →  ANALYZE  →  CONTAIN  →  ERADICATE  →  RECOVER  →  LESSONS LEARNED
 DE.AE       RS.AN                 RS.AN       RS.MI       RS.MI / PR     RC.RP       ID.IM
```

1. **Don't assume.** Four competing hypotheses (cryptominer, other malware, legitimate admin, app bug), each with a test that confirms or rules it out.
2. **Preserve before you change.** Volatile data and memory first, then disk snapshots, then containment. Never reboot or delete first.
3. **Rebuild, don't clean.** A compromised VM is replaced from a hardened image; data restored from a pre-compromise backup; all secrets rotated.
4. **Close the gap.** ~4.5 h detection gap fixed with a "brute force followed by success" Sentinel rule, plus removal of public SSH and password login.

## 🗺️ MITRE ATT&CK Coverage

| Technique | ID |
|---|---|
| Brute Force: Password Guessing | T1110.001 |
| Valid Accounts | T1078 |
| Unix Shell | T1059.004 |
| Ingress Tool Transfer | T1105 |
| Scheduled Task/Job: Cron | T1053.003 |
| SSH Authorized Keys | T1098.004 |
| Resource Hijacking | T1496 |

## 🔎 Sample Detection (Microsoft Sentinel)

```kql
Perf
| where ObjectName == "Processor" and CounterName == "% Processor Time" and InstanceName == "_Total"
| summarize AvgCPU = avg(CounterValue) by Computer, bin(TimeGenerated, 5m)
| where AvgCPU > 90
```

More queries, including brute force followed by a successful login, are in the [playbook](response-playbook.md#2-detect-and-triage-target-15-min-decm-deae-rsma).

## ⚠️ Note

This is a **scenario-based exercise**. Timestamps, counts and IP addresses (RFC 5737 documentation ranges) are illustrative. Items not given in the scenario are clearly marked *hypothesis / to confirm*.

---

<p align="center">Built by <a href="https://officialupright.github.io">Ifeanyi Solomon Uneze</a> · SOC Analyst · <a href="https://www.linkedin.com/in/ifeanyi-solomon-uneze-6536b8450/">LinkedIn</a></p>
