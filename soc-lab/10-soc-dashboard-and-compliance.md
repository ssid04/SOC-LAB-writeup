# Practical 10: SOC Dashboard and Compliance Reporting

**Author:** Siddharth Raj | **Reg. No.:** 12410956
**Previous:** [Practical 9](09-cloud-security-monitoring.md)

## Expected outcomes

- A student-created SOC dashboard with 6 to 8 useful panels.
- A metrics summary covering detection volume, severity, sources and response timing.
- A compliance evidence report mapped to a framework module (NIST 800-53 here), with a clear "not certification" statement.

## Part B: Core SOC visualizations

In the Wazuh dashboard I used **Dashboard management → Visualizations**, created each visualization from the `wazuh-alerts-*` index (choose a metric and bucket, save, then add to a custom dashboard).

![Configuring a visualization: split slices by rule.level, size 10](images/p10-visualization-buckets.png)

I created **eight** saved visualizations:

| Panel | Type | Purpose |
|---|---|---|
| SOC - Alerts by Severity | Pie/donut on `rule.level` | Quick prioritisation |
| SOC - Alerts Over Time | Line / date histogram | Trend and spike detection |
| Top agents | Bar by `agent.name` | Identify noisy or affected hosts |
| Top Rule Descriptions | Horizontal bar | Understand detection drivers |
| Windows Failed Logons | Vertical bar, filtered to failed logons | Account attack visibility |
| Suricata Network IDS Alerts | Horizontal bar, Suricata source | Network IDS visibility |
| FIM Events | Horizontal bar | File-change monitoring |
| MITRE ATT&CK | Horizontal bar | Technique/tactic perspective |

![The eight saved visualizations](images/p10-saved-visualizations.png)

## Part C: Practical SOC metrics

I used the Practical 8 incident timestamps together with current dashboard counts. Enterprise-grade metrics may need case-management data that a small lab does not have, so this exercise relies on transparent calculations rather than pretending the lab has production maturity.

From the Wazuh overview, the severity breakdown showed **0 critical, 0 high, 67 medium and 2,251 low** alerts, meaning most lab activity was low-severity noise with a small set of alerts worth investigating.

## Part D: Compliance dashboard review (NIST 800-53)

I opened the NIST 800-53 module and reviewed each agent separately.

| Agent | Total alerts | Max rule level |
|---|---|---|
| KALI-ANALYST | 519 | 7 |
| WIN10-ENDPOINT | 2,032 | 12 |

![NIST 800-53 dashboard for KALI-ANALYST](images/p10-nist-kali.png)

![NIST 800-53 dashboard for WIN10-ENDPOINT](images/p10-nist-win10.png)

The most frequently hit requirement was **AU.6 (Audit Review, Analysis and Reporting)**, followed by **SI.4 (System Monitoring)**.

![NIST 800-53 requirements and hit counts](images/p10-nist-controls.png)

### Three control mappings and the evidence behind them

1. **AU.6, Audit Review, Analysis and Reporting:** Wazuh continuously collects, normalises and lets analysts review audit records from the endpoints. The control view shows well over a thousand AU.6 hits from WIN10-ENDPOINT.
2. **SI.4, System Monitoring:** the Sysmon rule **"Suspicious Process - svchost.exe"** (rule 61618, level 12) maps to AU.6 and SI.4, showing that the endpoint is actively monitored for suspicious process behaviour.
3. **AU.6 (service changes):** the alert **"Service startup type was changed"** (rule 61104, level 3) maps to AU.6, showing that configuration and service changes are logged for review.

![Recent events for a control, including rule 61618 and rule 61104](images/p10-nist-recent-events.png)

## Compliance statement

A SIEM dashboard helps *demonstrate monitoring evidence*, but it does **not** by itself make an organisation compliant or certified. Compliance depends on policies, processes, scope and independent assessment as well as technical monitoring.

## Takeaway

Dashboards turn thousands of raw events into something an analyst and a manager can both use. Mapping alerts to framework controls shows which technical evidence supports which requirement, as long as it is presented honestly as evidence and not as certification.
