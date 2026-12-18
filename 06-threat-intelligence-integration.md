# Practical 6: Threat Intelligence Integration

**Author:** Siddharth Raj | **Reg. No.:** 12410956
**Previous:** [Practical 5](05-ids-ips-suricata.md) | **Next:** [Practical 7: Endpoint Detection and Response](07-endpoint-detection-and-response.md)

## Objective

Use indicators of compromise (IOCs) to drive detection in Wazuh and Suricata, without touching real malicious infrastructure.

## Part A: Obtain a feed

URLhaus and ThreatFox publish community threat-intelligence datasets and APIs. Automated retrieval from the current URLhaus API requires an Auth-Key.

## Part B: Create a training IOC CDB list

To prove the detection logic first, I used reserved documentation-only values (RFC 5737 address ranges and a `.example` domain). On the Wazuh server I created `/var/ossec/etc/lists/soclab-iocs`:

```
203.0.113.50:training-malicious-ip
198.51.100.77:training-c2-ip
soclab-malicious.example:training-domain
```

![The soclab-iocs CDB list](images/p06-soclab-iocs-list.png)

Then I referenced the lists inside the `<ruleset>` section of `/var/ossec/etc/ossec.conf`:

```xml
<list>etc/lists/external-iocs</list>
<list>etc/lists/soclab-iocs</list>
```

![Lists registered in the ruleset section](images/p06-ruleset-lists.png)

## Part C: Create a custom rule that matches an IOC

Different decoders expose different IP fields, so for the first demonstration I used a controlled custom log with a predictable format. On Kali:

```bash
echo "Aug 19 13:00:00 kali soclab: test connection srcip=203.0.113.50 action=allowed" | sudo tee -a /var/log/soclab.log
```

![Writing the IOC test event to the custom log](images/p06-ioc-test-event.png)

The first rule detects the reserved IOC string:

```xml
<group name="soclab,threat_intel,">
  <rule id="100020" level="10">
    <match>203.0.113.50</match>
    <description>Training IOC observed in lab telemetry</description>
  </rule>
</group>
```

A robust production IOC rule should match a **decoded field** (such as `srcip`) rather than free text. As an extension, the Wazuh CDB lookup compares a decoded IP, hash, user or domain field against a CDB list and alerts when a key matches. The list field name must be adapted to the actual decoded field seen in the Wazuh event.

## Part D: Import a small external IOC snapshot

1. Obtain a CSV/JSON snapshot from URLhaus or ThreatFox. For a proof of concept, do not use every indicator.
2. Inspect the structure with `head`, `jq` or a spreadsheet and identify the type, indicator value, first/last seen, confidence/tag and source fields.
3. Select a limited set of indicators (20 to 50) suitable for demonstrating list management. **Do not connect to them.**
4. Convert them to `key:value` lines for a Wazuh CDB list (`indicator:source-tag`).
5. Back up the old list, replace or update it, validate the configuration and restart the manager.
6. Record the feed timestamp so an analyst knows how fresh the intelligence is.

![External IOC list in ip:port format](images/p06-external-iocs-list.png)

## Part E: Integrate intelligence with Suricata

For a deterministic IDS test I used a rule with a reserved training IP rather than a real malicious host:

```
alert ip 203.0.113.50 any -> $HOME_NET any (msg:"SOC-LAB external IOC IP match"; sid:1000010; rev:1;)
```

Because the reserved address never sends real traffic into the lab, this is mainly a rule-management exercise. The operational evidence comes from Wazuh matching controlled telemetry that contains sanitised IOC values.

## Takeaway

Threat intelligence is only useful if it is current, matched against the right field, and handled safely. Using reserved documentation values lets me prove the detection logic without any contact with real malicious infrastructure.
