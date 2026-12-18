# Practical 7: Endpoint Detection and Response (EDR)

**Author:** Siddharth Raj | **Reg. No.:** 12410956
**Previous:** [Practical 6](06-threat-intelligence-integration.md) | **Next:** [Practical 8: Incident Response and Threat Hunting](08-incident-response-and-threat-hunting.md)

## Objective

Detect file changes and malware-like behaviour on the Windows endpoint using Wazuh, Windows Defender and Sysmon.

## Part A: File Integrity Monitoring (FIM)

1. Create `C:\SOC-Lab\Monitored` on Windows.
2. Edit the Wazuh agent's `ossec.conf` as Administrator.
3. Inside the `<syscheck>` block, add a real-time monitored directory:

```xml
<directories check_all="yes" report_changes="yes" realtime="yes">C:\SOC-Lab\Monitored</directories>
```

```powershell
Restart-Service -Name wazuh
```

4. Create, modify and delete `test.txt` inside the monitored directory.
5. In Wazuh, open **Endpoint security → File Integrity Monitoring** and locate the resulting alerts.

## Part B: Collect Windows Defender events

Make sure Wazuh collects the **Windows Defender Operational** channel. If it is not already collected, add an `eventchannel` localfile block for `Microsoft-Windows-Windows Defender/Operational` and restart the agent. Then run a normal Defender quick scan and confirm the events arrive in Wazuh.

## Part C: Safe malware-detection demonstration with EICAR

I used only the **EICAR test file**, a harmless antivirus test string designed to verify malware-detection pipelines. No real malware was downloaded or executed.

Windows Defender should detect and quarantine the file, producing Defender logs that Wazuh collects. For each test I recorded the Defender event, timestamp, file path and Wazuh alert, then confirmed the file was quarantined or removed.

![Wazuh events including Windows Defender and process-creation alerts for WIN10-ENDPOINT](images/p07-wazuh-defender-and-process-events.png)

## Part D: Correlate process and network activity

I generated benign activity on Windows:

```powershell
Start-Process notepad.exe
Start-Process powershell.exe -ArgumentList '-NoProfile -Command "Get-Process | Select-Object -First 5"'
Test-NetConnection 192.168.57.30 -Port 8080
```

Then I:

1. Opened the Sysmon Operational log and identified **Event ID 1** for each process and **Event ID 3** for the network connection (when enabled in the Sysmon configuration).
2. Searched the same period in Wazuh and correlated process path, parent process, destination IP/port and user.
3. Explained how an EDR-style endpoint view can identify the process responsible for network activity.

## Takeaway

Endpoint telemetry answers a question a packet capture cannot: *which process on which host made this connection, and who was the user?* Combining FIM, Defender and Sysmon gives layered visibility of file, malware and process behaviour.
