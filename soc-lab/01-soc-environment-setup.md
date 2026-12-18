# Practical 1: SOC Environment Setup

**Author:** Siddharth Raj | **Reg. No.:** 12410956
**Next:** [Practical 2: SIEM Configuration and Monitoring](02-siem-configuration-and-monitoring.md)

## Objective

Build a repeatable virtual SOC lab and get Windows and Linux telemetry flowing into a Wazuh SIEM.

## Lab design

All machines run in Oracle VirtualBox on a dedicated NAT network named **SOC lab network** (`192.168.57.0/24`), so lab traffic is isolated from my real network.

| System | Hostname / agent name | IP address | Role |
|---|---|---|---|
| Ubuntu | SOC-WAZUH | 192.168.57.10/24 | Wazuh all-in-one server (manager, indexer, dashboard) |
| Windows 10 | WIN10-ENDPOINT | 192.168.57.20/24 | Monitored endpoint (Wazuh agent, Sysmon) |
| Kali Linux | KALI-ANALYST | 192.168.57.30/24 | Analyst workstation, Suricata sensor, traffic generator |

## 1. Create the NAT network

In VirtualBox: **File → Tools → Network Manager (Ctrl+H) → NAT Networks → Create**. Name it `SOC lab network` with IPv4 prefix `192.168.57.0/24`, then attach each VM's network adapter to it.

![VirtualBox NAT network named SOC lab network](images/p01-virtualbox-nat-network.png)

![VM adapter attached to the SOC lab network](images/p01-adapter-attached-to-nat.png)

## 2. Configure static IP addresses

**Kali Linux**

```bash
nmcli con show
sudo nmcli con mod "Wired connection 1" ipv4.method manual \
  ipv4.addresses 192.168.57.30/24 ipv4.gateway 192.168.57.2 \
  ipv4.dns "192.168.57.2 8.8.8.8"
sudo nmcli con up "Wired connection 1"
ip -br address
```

**Windows 10:** Settings → Network & Internet → Change adapter options → Ethernet → Properties → Internet Protocol Version 4 (TCP/IPv4), then set the address, subnet, gateway and DNS. Verify:

```powershell
ipconfig /all
ping 192.168.57.10
ping 192.168.57.30
```

## 3. Install Wazuh on Ubuntu

```bash
sudo apt update && sudo apt -y upgrade
sudo apt install -y curl ca-certificates
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

The `-a` option installs the manager, indexer and dashboard on one machine.

## 4. Enrol the Windows agent

In the dashboard open **Agents management → Deploy new agent**, choose Windows, enter the manager address `192.168.57.10` and set the agent name to `WIN10-ENDPOINT`. Use the agent version that matches the server version.

![Agent deployment wizard: server address and agent name](images/p01-agent-wizard-server-address.png)

Run the generated command in an elevated PowerShell window:

![Generated Windows agent install command](images/p01-windows-agent-install-command.png)

```powershell
msiexec.exe /i .\wazuh-agent-4.14.7-1.msi /q WAZUH_MANAGER="192.168.57.10"
Start-Service wazuhsvc
Get-Service wazuhsvc
```

If the agent stays *pending*, check Windows Firewall, the manager IP, DNS/routing and that the VM can ping the Wazuh server.

## 5. Enrol the Kali agent

Use the Linux (Debian/Ubuntu) command from **Deploy new agent** with the manager IP `192.168.57.10`, then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
sudo systemctl status wazuh-agent --no-pager
```

If it does not appear as active, inspect `/var/ossec/logs/ossec.log` and test connectivity to the manager. After both agents were active I took a snapshot named **P1-BASELINE** on all three VMs.

## 6. Enable Windows process telemetry

1. Run `gpedit.msc`.
2. **Computer Configuration → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Audit Policies → Detailed Tracking → Audit Process Creation → Success**.
3. **Computer Configuration → Administrative Templates → System → Audit Process Creation → Include command line in process creation events → Enabled**.

Test and confirm **Event ID 4688** in Event Viewer → Windows Logs → Security:

```powershell
whoami
cmd /c echo SOC-LAB-PROCESS-TEST
```

## 7. Install Sysmon and send it to Wazuh

```powershell
cd C:\SOC-Lab\Sysmon
.\Sysmon64.exe -accepteula -i .\sysmonconfig.xml
Get-Service Sysmon64
```

Sysmon events appear under Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational. The event IDs used later are **1** (process creation), **3** (network connection) and **11** (file creation).

Tell the Wazuh agent to collect the Sysmon channel by adding this block inside `<ossec_config>` in `C:\Program Files (x86)\ossec-agent\ossec.conf`, then restart the agent:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

```powershell
Restart-Service -Name wazuh
```

![Sysmon localfile block inside ossec.conf](images/p01-sysmon-localfile-block.png)

## 8. Verify in Wazuh

Generate processes (`notepad.exe`, `whoami.exe`, `cmd.exe`), then open **Threat hunting / Discover**, filter `agent.name: WIN10-ENDPOINT` and expand an event to identify the process image, parent process, user and timestamp.

![Wazuh Discover showing process-created events for WIN10-ENDPOINT](images/p01-wazuh-process-created-events.png)

## 9. Install analyst tools on Kali

```bash
sudo apt update
sudo apt install -y wireshark tshark tcpdump nmap suricata jq curl
wireshark --version
tshark --version
suricata --build-info | head
```

## Takeaway

A SIEM is only as good as its telemetry. Process creation auditing with command lines, plus Sysmon, gives far richer endpoint visibility than default Windows logging, and a clean snapshot (`P1-BASELINE`) makes the lab easy to restore.
