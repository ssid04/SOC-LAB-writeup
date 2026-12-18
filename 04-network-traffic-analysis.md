# Practical 4: Network Traffic Analysis

**Author:** Siddharth Raj | **Reg. No.:** 12410956
**Previous:** [Practical 3](03-log-and-event-analysis.md) | **Next:** [Practical 5: Intrusion Detection and Prevention with Suricata](05-ids-ips-suricata.md)

## Objectives

- Capture traffic with Wireshark/TShark and distinguish capture filters from display filters.
- Analyse ARP, ICMP, DNS, the TCP handshake, HTTP and common scan patterns.
- Build a small normal-traffic baseline and compare it with reconnaissance activity.
- Export a PCAP suitable for later IDS analysis.

## Step 1: Identify the correct interface

```bash
ip -br address
ip route
tshark -D
```

The lab interface is `eth0`, carrying `192.168.57.30`. I verified this rather than assuming it.

![Interface and route verification on Kali](images/p04-interface-and-route.png)

## Step 2: Capture a normal baseline

1. Start a Wireshark capture on the lab interface with no display filter.
2. From Windows, ping Kali four times.
3. From Windows, perform a DNS lookup for a permitted public domain.
4. On Kali, start a temporary web server, then request it from Windows.
5. Stop the capture after 2 to 3 minutes and save it as `baseline.pcapng`.

```bash
# Kali: temporary web server
mkdir -p ~/soclab-web && cd ~/soclab-web
echo "SOC lab normal HTTP traffic" > index.html
python3 -m http.server 8080 --bind 0.0.0.0
```

```powershell
# Windows PowerShell
Test-Connection 192.168.57.30 -Count 4
Resolve-DnsName example.com
Invoke-WebRequest http://192.168.57.30:8080/ -UseBasicParsing
```

![Windows pinging Kali: 4 sent, 4 received, 0% loss, TTL 64](images/p04-baseline-ping.png)

![Browser reaching the Kali web server on port 8080](images/p04-baseline-http-server.png)

![Test-Connection from PowerShell](images/p04-test-connection.png)

## Step 3: Generate controlled reconnaissance traffic

Start a fresh capture before scanning, and keep the scan limited to the lab VM and a small port list.

```bash
# Discover a limited set of common ports on the Windows lab VM
sudo nmap -sS -Pn -p 22,80,135,139,443,445,3389 192.168.57.20

# Service detection on those lab ports only
sudo nmap -sV -Pn -p 135,139,445,3389 192.168.57.20
```

Every scanned port was reported as **filtered**, consistent with Windows Firewall dropping unsolicited connections. The scan completed in about 14 seconds. I saved the capture as `reconnaissance.pcapng`.

![Nmap SYN scan results: all ports filtered](images/p04-nmap-syn-scan.png)

## Step 4: Analyse the scan in Wireshark

Apply the display filter that isolates connection attempts:

```
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

Then compare it with the baseline and use **Statistics → Conversations** and **Statistics → Endpoints** to identify the dominant source and destination.

![Wireshark showing SYN packets from Kali to many ports on the Windows VM](images/p04-wireshark-syn-filter.png)

**Why it differs from normal traffic:** a rapid series of SYN packets from one source to many different ports, with no completed handshakes, is characteristic of reconnaissance. A normal TCP connection is one SYN, one SYN/ACK and one ACK to a single service.

## Step 5: TShark extraction

```bash
# List SYN packets with time, source, destination and destination port
tshark -r reconnaissance.pcapng -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e frame.time -e ip.src -e ip.dst -e tcp.dstport | head -n 30

# Count destination ports in the scan
tshark -r reconnaissance.pcapng -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e tcp.dstport | sort | uniq -c | sort -nr
```

![TShark extraction of scan SYN packets](images/p04-tshark-syn-extraction.png)

![TShark detail view of the SYN packets](images/p04-tshark-syn-detail.png)

![Destination port counts: each scanned port appears twice](images/p04-tshark-port-count.png)

Each of the seven scanned ports appears twice, an initial SYN plus a retransmission, which is typical when a port does not answer.

## Expected outcomes achieved

- A PCAP with normal traffic (`baseline.pcapng`) and a PCAP with controlled suspicious traffic (`reconnaissance.pcapng`).
- Multiple meaningful Wireshark display filters, including the SYN-without-ACK filter above.
- A protocol-by-protocol interpretation of the observed behaviour.

## Takeaway

Comparing against a baseline makes reconnaissance obvious, and the same SYN pattern that is easy to see in a packet capture is exactly what IDS rules (next practical) are designed to detect.
