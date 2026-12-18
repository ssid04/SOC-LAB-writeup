# Practical 3: Log and Event Analysis

**Author:** Siddharth Raj | **Reg. No.:** 12410956
**Previous:** [Practical 2](02-siem-configuration-and-monitoring.md) | **Next:** [Practical 4: Network Traffic Analysis](04-network-traffic-analysis.md)
**Prerequisite:** Practicals 1 and 2, Sysmon installed on Windows.

## Objectives

- Collect and interpret Windows and Linux logs at the source before relying on a SIEM.
- Use Event Viewer, `Get-WinEvent`, `journalctl`, `grep`, `awk` and simple time-based correlation.
- Recognise authentication, process, network and file events useful to a SOC analyst.
- Build a small incident timeline and compare local evidence with Wazuh.

## Part A: Windows Event Viewer analysis

1. Open Event Viewer (`eventvwr.msc`) and expand **Windows Logs → Security**. The Security log held about 23,000 events.

![Event Viewer Security log](images/p03-event-viewer-security-log.png)

2. Use **Filter Current Log** to search for **4624** (successful logon), **4625** (failed logon) and **4688** (process creation).

![Filter Current Log with Event ID 4688](images/p03-filter-event-4688.png)

![Filtered 4688 results: roughly 9,950 events](images/p03-filtered-4688-results.png)

3. For each event I recorded `TimeCreated`, account, logon type, process name, source workstation/IP and status or failure reason.
4. Opened **Applications and Services Logs → Microsoft → Windows → Sysmon → Operational**, filtered Event IDs **1, 3 and 11**, and compared the XML/Details view with the Security log.
5. Identified where Sysmon gives more process context than a standard Windows event (parent process, hashes, network connections).

## Part B: PowerShell-based Windows log analysis

```powershell
# Recent failed logons
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-2)} |
  Select-Object TimeCreated, Id, ProviderName, Message | Format-List

# Recent process creation
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddHours(-2)} |
  Select-Object -First 10 TimeCreated, Id, Message

# Recent Sysmon process events
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=(Get-Date).AddHours(-2)} |
  Select-Object -First 10 TimeCreated, Message
```

## Part C: Kali / Linux log analysis

```bash
# Events from the current boot
sudo journalctl -b --no-pager | tail -n 100

# SSH service events (if SSH is installed/running)
sudo journalctl -u ssh --since "2 hours ago" --no-pager

# Authentication-related keywords
sudo journalctl --since "2 hours ago" --no-pager | grep -Ei "sudo|authentication|failed|session"

# Custom lab log
sudo tail -n 50 /var/log/soclab.log

# Simple parsing: print the first five fields of each line
sudo awk '{print $1,$2,$3,$4,$5}' /var/log/soclab.log | tail
```

![journalctl output from the current boot](images/p03-journalctl-output.png)

![Custom lab log containing test and IOC events](images/p03-soclab-log-tail.png)

## Part D: Controlled event generation

1. Record the current time on both machines and fix any significant clock difference first.
2. **Windows:** start `notepad.exe`, run `whoami` and `ipconfig`, create a text file, then make two incorrect local logon attempts followed by a correct login.
3. **Kali:** use `sudo` once, start/stop a harmless service, and write a `SOC-LAB` marker to `/var/log/soclab.log`.
4. Wait 1 to 2 minutes, then collect the local evidence using the commands above.

## Part E: Compare local logs with Wazuh

1. In Wazuh, set an exact time range covering the activity and filter by agent.
2. Search for the evidence recorded in the timeline.
3. Pick at least two events and compare the raw Windows/Linux record with the normalised Wazuh alert.
4. Document which fields make cross-platform analysis easier after normalisation.

## Takeaway

Raw logs are noisy (thousands of process-creation events in a short time), and each platform formats events differently. Wazuh normalises them into shared fields, so a single search works across Windows and Linux, but reading logs at the source is what lets an analyst trust and verify the SIEM.
