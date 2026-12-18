# Practical 5: Intrusion Detection and Prevention with Suricata

**Author:** Siddharth Raj | **Reg. No.:** 12410956
**Previous:** [Practical 4](04-network-traffic-analysis.md) | **Next:** [Practical 6: Threat Intelligence Integration](06-threat-intelligence-integration.md)
**Prerequisites:** Suricata on KALI-ANALYST, Wazuh agent enrolled, snapshot of all machines taken first.

## Expected outcomes

- Suricata detects lab traffic and writes `eve.json` and `fast.log`.
- Wazuh receives the Suricata alerts.
- Clear understanding of alert-only IDS mode versus drop-capable IPS mode.

## Part A: Install Suricata and update rules

```bash
sudo apt update
sudo apt install -y suricata jq
suricata --build-info | head -n 30
sudo suricata-update
```

Then identify the capture interface with `ip -br address`, back up `/etc/suricata/suricata.yaml`, and set `HOME_NET` to the lab network:

```yaml
HOME_NET: "[192.168.57.0/24]"
```

![HOME_NET set to the lab network in suricata.yaml](images/p05-home-net.png)

Also confirm EVE JSON output is enabled (logs go to `/var/log/suricata`).

## Part B: Add safe custom IDS rules

Create `/etc/suricata/rules/soclab.rules`:

```
alert icmp any any -> $HOME_NET any (msg:"SOC-LAB ICMP observed"; itype:8; sid:1000001; rev:1;)
alert tcp any any -> $HOME_NET 8080 (msg:"SOC-LAB TCP to training web port"; flags:S; sid:1000002; rev:1;)
alert ip 203.0.113.50 any -> $HOME_NET any (msg:"SOC-LAB external IOC IP match"; sid:1000010; rev:1;)
```

![The three custom rules in soclab.rules](images/p05-soclab-rules.png)

Reference the file under `rule-files` in `suricata.yaml`, alongside the Suricata-managed rules:

```yaml
rule-files:
  - suricata.rules
  - /etc/suricata/rules/soclab.rules
```

![soclab.rules added to rule-files](images/p05-rule-files.png)

Validate, restart and check the service:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl restart suricata
sudo systemctl status suricata --no-pager
```

The configuration test loaded successfully. It also warned that rule 1000002 had no direction specified for the port match, so Suricata disabled the to-client direction. This was worth reading rather than just checking for "success".

![Configuration test passing with a rule warning](images/p05-config-test.png)

![Suricata 8.0.7 running as a service](images/p05-suricata-status.png)

## Part C: Trigger IDS alerts

1. From Windows, ping Kali to trigger the ICMP rule.
2. Start the temporary Python web server on Kali port 8080 and connect from Windows.
3. Run the restricted Nmap scan from Practical 4 against Windows.
4. Inspect `fast.log` and EVE JSON:

```bash
sudo tail -n 30 /var/log/suricata/fast.log
sudo jq 'select(.event_type=="alert") | {timestamp,src_ip,dest_ip,alert}' /var/log/suricata/eve.json | tail -n 50
```

![fast.log showing SOC-LAB TCP to training web port alerts](images/p05-fast-log.png)

![eve.json alert: SOC-LAB ICMP observed, 192.168.57.20 to 192.168.57.30, severity 3](images/p05-eve-json-alert.png)

## Part D: Forward EVE JSON to Wazuh

On KALI-ANALYST add this block to `/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <location>/var/log/suricata/eve.json</location>
  <log_format>json</log_format>
</localfile>
```

```bash
sudo systemctl restart wazuh-agent
```

![eve.json added as a localfile in ossec.conf](images/p05-wazuh-localfile-eve.png)

Then generate the ICMP and port 8080 events again, filter `agent.name = KALI-ANALYST` in Wazuh, and compare one raw Suricata JSON alert with the normalised Wazuh alert. The alert appeared in Wazuh as **"Suricata: Alert - SOC-LAB TCP to training web port"** (rule ID 86601).

## Part E: Controlled IPS demonstration (NFQUEUE)

This is an inline demonstration that blocks only ICMP echo requests entering Kali, which is safer and easier to verify than blocking arbitrary internet traffic.

1. Check the build information and verify NFQ/NFQUEUE support.
2. Stop the normal Suricata service so a second instance does not compete for resources.
3. Add a temporary drop rule and queue only ICMP traffic:

```bash
# Add to /etc/suricata/rules/soclab.rules
drop icmp any any -> $HOME_NET any (msg:"SOC-LAB IPS blocked ICMP"; itype:8; sid:1000003; rev:1;)

sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl stop suricata

# Queue only ICMP traffic for this teaching test
sudo iptables -I INPUT -p icmp -j NFQUEUE --queue-num 0
sudo iptables -I OUTPUT -p icmp -j NFQUEUE --queue-num 0
```

4. From Windows, ping `192.168.57.30`. The matching packets should be blocked and Suricata should log the alert/drop.
5. Stop inline Suricata with Ctrl+C, **immediately remove the temporary queue rules** and restart normal Suricata.

## Takeaway

An IDS gives visibility, an IPS gives enforcement, and enforcement needs much more care because a bad rule can block legitimate traffic. Forwarding `eve.json` into Wazuh puts network detections next to endpoint alerts for correlation.
