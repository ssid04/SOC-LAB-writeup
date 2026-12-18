# Practical 8: Incident Response and Threat Hunting

**Author:** Siddharth Raj | **Reg. No.:** 12410956
**Previous:** [Practical 7](07-endpoint-detection-and-response.md) | **Next:** [Practical 9: Cloud Security Monitoring](09-cloud-security-monitoring.md)

## Expected outcomes

- A complete incident ticket covering triage, scope, evidence, ATT&CK mapping, containment, recovery and lessons learned.
- At least three threat-hunting queries or filters and one cross-source correlation.
- A measurable response timeline.

## Incident scenario

A safe, synthetic scenario built from earlier practicals:

> repeated failed Windows logons → successful logon → PowerShell starts → connection to Kali port 8080 → file created in a monitored directory

None of these actions is inherently malicious, but the sequence lets me practise evidence-based incident reasoning.

![Failed logon attempt on the Windows endpoint](images/p08-failed-logon.png)

![PowerShell connection test to Kali port 8080](images/p08-test-netconnection.png)

## Phase 1: Preparation and triage

1. Record the alert time, affected agent, rule description, severity, source/destination and initiating user or process.
2. Classify the alert as true positive, benign true positive, false positive or needs more evidence.
3. Assign an initial priority using asset criticality, event severity, confidence and potential impact.
4. Create an incident ID and start a timeline.

| Field | Entry |
|---|---|
| Incident ID | SOC-LAB-IR-001 |
| Detection source | Wazuh / Sysmon / Suricata / Defender |
| Affected asset | WIN10-ENDPOINT |
| Time first observed | 22 Nov 2026, 06:10:58 |
| Analyst | Siddharth Raj |

## Phase 2: Evidence collection

- Export or screenshot the originating Wazuh alert without altering endpoint logs.
- Collect relevant Windows events (4624, 4625, 4688 and Sysmon 1, 3, 11 as applicable).
- Collect the Suricata alert JSON and/or PCAP if the connection was captured.
- Record the file hash and path of changed files, and do not delete anything until the evidence is documented.
- Record the current network configuration and active connections.

```powershell
# Windows evidence
Get-Date
Get-NetTCPConnection | Sort-Object State,RemoteAddress
Get-Process | Sort-Object ProcessName | Select-Object -First 30
Get-FileHash C:\SOC-Lab\Monitored\test.txt -Algorithm SHA256
```

```bash
# Kali evidence
date -Iseconds
sudo tail -n 50 /var/log/suricata/fast.log
sudo jq 'select(.event_type=="alert")' /var/log/suricata/eve.json | tail -n 50
```

![Evidence collection: Get-Date and Get-NetTCPConnection](images/p08-evidence-collection.png)

## Cross-source correlation in Wazuh

Around 06:10 on 22 Nov 2026 a single Wazuh view lined up evidence from several sources:

| Time | Agent | Alert | Rule ID | Level |
|---|---|---|---|---|
| 06:10:45 | KALI-ANALYST | Suricata: Alert - SOC-LAB TCP to training web port | 86601 | 3 |
| 06:10:47 | siddharth-VirtualBox (Wazuh server) | PAM: Login session opened | 5501 | 3 |
| 06:10:58 | WIN10-ENDPOINT | Sysmon - Suspicious Process - svchost.exe | 61618 | 12 |
| 06:10:58 | WIN10-ENDPOINT | A process was created | 67027 | 3 |

![Wazuh alert timeline around the incident](images/p08-wazuh-alert-timeline.png)

The level 12 Sysmon alert was the highest-severity item in the window. It is the kind of alert that needs triage (parent process, file path, signature) before it is called a true or a false positive. Network-side evidence from Suricata and endpoint-side evidence from Sysmon and Windows describe the same activity from two angles.

## Example threat-hunting filters for this scenario

- Windows failed logons: `agent.name: WIN10-ENDPOINT` combined with failed-logon rules (Event ID 4625).
- High-severity endpoint events: `agent.name: WIN10-ENDPOINT AND rule.level >= 10`.
- Network IDS alerts: `agent.name: KALI-ANALYST` filtered on Suricata rule descriptions.

## Takeaway

Incidents are reconstructed by correlating sources, not by reading a single alert. Preserve evidence before changing anything, and keep a timestamped timeline so response time can be measured.
