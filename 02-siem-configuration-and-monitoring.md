# Practical 2: SIEM Configuration and Monitoring

**Author:** Siddharth Raj | **Reg. No.:** 12410956
**Previous:** [Practical 1](01-soc-environment-setup.md) | **Next:** [Practical 3: Log and Event Analysis](03-log-and-event-analysis.md)
**Prerequisite:** Practical 1 completed (both agents enrolled).

## Objective

Understand what data Wazuh collects by default, then extend detection with a custom log source and a custom rule.

## Phase 1: Verify default data sources

1. Open **Wazuh → Agents management** and confirm both agents are **Active**.
2. Open **Threat hunting / Discover** and set the time range to *Last 30 minutes*.
3. Filter `agent.name = WIN10-ENDPOINT` and identify Security, System, Application and Sysmon events.
4. Filter `agent.name = KALI-ANALYST` and identify the authentication and system events already collected.
5. Record the fields common to all sources: timestamp, agent name, rule level, rule description, source IP, user, process and event ID (when available).

![Both agents active: WIN10-ENDPOINT (001) and KALI-ANALYST (002)](images/p02-agents-active.png)

## Phase 2: Add a dedicated custom log on Kali

A custom log file lets me generate predictable events independent of system services.

```bash
sudo touch /var/log/soclab.log
sudo chmod 640 /var/log/soclab.log
sudo chown root:adm /var/log/soclab.log
```

![Creating the custom log file with correct permissions](images/p02-create-soclab-log.png)

Add the file as a monitored source in `/var/ossec/etc/ossec.conf` on KALI-ANALYST, then restart the agent:

```xml
<localfile>
  <location>/var/log/soclab.log</location>
  <log_format>syslog</log_format>
</localfile>
```

```bash
sudo systemctl restart wazuh-agent
```

## Phase 3: Create a custom Wazuh rule

On the Wazuh server, edit the local rules file:

```bash
sudo nano /var/ossec/etc/rules/local_rules.xml
```

![Editing local_rules.xml on the Wazuh server](images/p02-edit-local-rules.png)

The rule matches the text `SOC-LAB TEST ALERT`, has **rule ID 100001**, **level 8**, the description "SOC laboratory custom test alert detected" and the group `soclab_test`. The ID comes from the custom range so vendor rules are never overwritten.

Test it before restarting the manager:

```bash
sudo /var/ossec/bin/wazuh-logtest
# Paste when prompted:
Aug 26 12:00:00 kali soclab: SOC-LAB TEST ALERT user=student action=training
```

![wazuh-logtest ready for a test log line](images/p02-wazuh-logtest.png)

Confirm `wazuh-logtest` reports rule **100001** at level **8**, then restart the manager and send a real event from Kali:

```bash
sudo systemctl restart wazuh-manager
echo "$(date) kali soclab: SOC-LAB TEST ALERT user=$USER action=training" | sudo tee -a /var/log/soclab.log
```

![Appending a real test event to the monitored log](images/p02-append-test-event.png)

## Phase 4: Generate Windows events

On Windows 10, in both an administrator and a standard PowerShell window, I ran benign commands (`whoami`, `hostname`, `ipconfig`, `Get-Process`, `Start-Process notepad.exe`), created and edited an evidence file, ran a Windows Defender quick scan, and locked the workstation to enter a wrong password two or three times before logging in correctly. No automated password guessing was used.

```powershell
New-Item -ItemType Directory -Force C:\SOC-Lab | Out-Null
"first observation" | Out-File C:\SOC-Lab\evidence.txt
"second observation" | Add-Content C:\SOC-Lab\evidence.txt
Start-Process notepad.exe
```

![Benign commands run on the Windows endpoint](images/p02-windows-benign-commands.png)

## Phase 5: Investigate in Wazuh

1. Set the time range to *Last 15 minutes* and filter each agent separately.
2. Find custom rule **100001**, expand the alert and identify its source log and level.
3. Find Windows authentication, process and Sysmon events from the same period.
4. Sort by `rule.level` to show why a SIEM prioritises events instead of just storing them.
5. Save a useful search, for example:

```
agent.name:WIN10-ENDPOINT AND rule.level >= 5
```

## Takeaway

Testing rules with `wazuh-logtest` before restarting the manager prevents broken rules from disrupting detection, and rule levels turn a large event stream into something an analyst can triage.
