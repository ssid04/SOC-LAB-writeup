# SOC Lab: Building and Operating a Wazuh-Based Security Operations Environment

**Author:** Siddharth Raj | **Reg. No.:** 12410956

This repository documents a ten-part practical series in which I built a virtual Security Operations Center (SOC) lab and used it to practise the full detection and response lifecycle: collecting telemetry, centralising it in a SIEM, writing detections, analysing network traffic, detecting intrusions, using threat intelligence, handling an incident, reading cloud audit logs, and reporting results against a compliance framework.

Every practical has its own write-up with the commands I ran, the configuration I used, and screenshots of the results.

> **Safety note:** all activity was performed on isolated virtual machines that I own. Only benign or sanitised test data was used (for example the EICAR antivirus test file, reserved documentation IP ranges such as `203.0.113.0/24` and `192.0.2.0/24`, and sample CloudTrail logs). No real malware was run and no real malicious infrastructure was contacted.

## Lab architecture

All three virtual machines run in Oracle VirtualBox on a dedicated NAT network called **SOC lab network** (`192.168.57.0/24`).

```mermaid
flowchart LR
    subgraph NET["SOC lab network 192.168.57.0/24"]
        WIN["WIN10-ENDPOINT<br/>192.168.57.20<br/>Wazuh agent, Sysmon, Defender"]
        KALI["KALI-ANALYST<br/>192.168.57.30<br/>Wazuh agent, Suricata, Wireshark, Nmap"]
        WAZ["SOC-WAZUH (Ubuntu)<br/>192.168.57.10<br/>Wazuh manager, indexer, dashboard"]
    end
    WIN -- "Windows, Sysmon, Defender, FIM events" --> WAZ
    KALI -- "system logs, custom log, Suricata eve.json" --> WAZ
    KALI -. "controlled test traffic and scans" .-> WIN
```

| System | Name | IP address | Role |
|---|---|---|---|
| Ubuntu | SOC-WAZUH | 192.168.57.10 | Wazuh all-in-one server (manager, indexer, dashboard) |
| Windows 10 | WIN10-ENDPOINT (agent 001) | 192.168.57.20 | Monitored endpoint |
| Kali Linux | KALI-ANALYST (agent 002) | 192.168.57.30 | Analyst workstation, IDS sensor, traffic generator |

## Tools and versions

| Category | Tools |
|---|---|
| SIEM / EDR | Wazuh 4.14.7 (manager, indexer, dashboard, agents) |
| Endpoint telemetry | Sysmon, Windows Event Logs (4624, 4625, 4688), Windows Defender, File Integrity Monitoring |
| Network analysis | Wireshark, TShark, tcpdump, Nmap |
| IDS / IPS | Suricata 8.0.7 |
| Threat intelligence | Wazuh CDB lists, URLhaus / ThreatFox style IOC data |
| Cloud | AWS CloudTrail (sanitised sample logs), Wazuh `aws-s3` module design |
| Platforms | VirtualBox, Windows 10, Kali Linux, Ubuntu |

## Contents

| # | Practical | What it covers |
|---|---|---|
| 01 | [SOC Environment Setup](01-soc-environment-setup.md) | NAT network, static IPs, Wazuh installation, Windows and Linux agent enrolment, process auditing, Sysmon |
| 02 | [SIEM Configuration and Monitoring](02-siem-configuration-and-monitoring.md) | Default data sources, a custom log source, custom rule 100001, `wazuh-logtest`, saved searches |
| 03 | [Log and Event Analysis](03-log-and-event-analysis.md) | Event Viewer, `Get-WinEvent`, `journalctl`, `grep`, `awk`, comparing raw logs with normalised Wazuh alerts |
| 04 | [Network Traffic Analysis](04-network-traffic-analysis.md) | Baseline vs reconnaissance captures, Wireshark display filters, TShark extraction |
| 05 | [IDS/IPS with Suricata](05-ids-ips-suricata.md) | Custom Suricata rules, `fast.log` and `eve.json`, forwarding alerts to Wazuh, NFQUEUE IPS demo |
| 06 | [Threat Intelligence Integration](06-threat-intelligence-integration.md) | CDB IOC lists, IOC-matching rule 100020, importing an external IOC snapshot |
| 07 | [Endpoint Detection and Response](07-endpoint-detection-and-response.md) | File Integrity Monitoring, Defender events, EICAR test, Sysmon process and network correlation |
| 08 | [Incident Response and Threat Hunting](08-incident-response-and-threat-hunting.md) | Incident SOC-LAB-IR-001: triage, evidence collection, cross-source correlation |
| 09 | [Cloud Security Monitoring](09-cloud-security-monitoring.md) | CloudTrail event analysis with `jq`, detection hypothesis, Wazuh AWS integration design |
| 10 | [SOC Dashboard and Compliance Reporting](10-soc-dashboard-and-compliance.md) | Eight dashboard visualizations, severity metrics, NIST 800-53 control mapping |

The practicals build on each other: Practical 1 creates the environment, and later ones reuse its agents, logs and rules. Reading them in order is recommended.

## Highlights

- **End-to-end pipeline:** Windows event logs, Sysmon, Defender, Linux logs, a custom log and Suricata alerts all flow into one Wazuh dashboard.
- **Custom detections:** a custom Wazuh rule (100001), an IOC-matching rule (100020) and custom Suricata rules (sid 1000001, 1000002, 1000003, 1000010).
- **Detection validated at the source:** rules tested with `wazuh-logtest` and `suricata -T` before being applied.
- **Network and endpoint correlation:** the same activity viewed through packet captures, Suricata alerts and Sysmon events.
- **Incident handling:** a documented incident (SOC-LAB-IR-001) with timeline and evidence collection.
- **Reporting:** a Wazuh dashboard with eight panels and a NIST 800-53 compliance review that states clearly that monitoring evidence is not certification.

## Repository structure

```
.
├── README.md
├── 01-soc-environment-setup.md
├── 02-siem-configuration-and-monitoring.md
├── 03-log-and-event-analysis.md
├── 04-network-traffic-analysis.md
├── 05-ids-ips-suricata.md
├── 06-threat-intelligence-integration.md
├── 07-endpoint-detection-and-response.md
├── 08-incident-response-and-threat-hunting.md
├── 09-cloud-security-monitoring.md
├── 10-soc-dashboard-and-compliance.md
└── images/          # screenshots referenced by the write-ups
```

## Skills demonstrated

- SIEM and EDR deployment and tuning with Wazuh
- Windows and Linux log analysis and event normalisation
- Detection engineering (Wazuh rules, Suricata rules, IOC lists)
- Network traffic analysis and reconnaissance detection
- Endpoint monitoring (Sysmon, FIM, Defender)
- Incident triage, evidence handling and timeline building
- Cloud audit log analysis (AWS CloudTrail)
- Security metrics and compliance mapping (NIST 800-53)

## Notes

- IP addresses, hostnames and usernames in the screenshots belong to a private, isolated lab network.
- Lab credentials and API keys are not included in this repository.
- Compliance mappings in Practical 10 are evidence of monitoring only and do not represent a compliance certification.
