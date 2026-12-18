# wireshark-nmap-nikto-packet-analysis
Wireshark analysis of Nmap SYN, Nmap service and Nikto scans against a pfSense lab firewall, showing how each scan looks at packet level. Includes tcpdump captures, filters and findings.
# Packet Capture Analysis: Recognising Nmap and Nikto Scans on the Wire

A hands-on lab that captures the network traffic produced by three kinds of activity (normal browsing, Nmap scanning and Nikto web scanning) and uses Wireshark to show how each one looks on the wire. The goal is to learn what a scanner's fingerprint looks like at packet level, which is the knowledge behind IDS/IPS rules.

> **Scope:** All testing was done in my own isolated VirtualBox lab against my own pfSense firewall. Do not scan systems you do not own or have written permission to test.

## Lab setup

| Component | Details |
|---|---|
| Attacker | Kali Linux VM, 192.168.1.100 (interface `eth0`) |
| Target | pfSense firewall VM, LAN address 192.168.1.1 |
| Hypervisor | Oracle VirtualBox |
| Capture tool | `tcpdump` on Kali, saved as `.pcap` |
| Analysis tool | Wireshark 4.6.4 |

Only Kali and pfSense were running during the captures, and Firefox was closed on Kali so background traffic would not pollute the files.

## Method

Each capture used two terminal tabs on Kali, run from `~/captures`:

1. **Tab 1:** start the capture, then wait for "listening on eth0".
   ```
   sudo tcpdump -i eth0 -w <name>.pcap
   ```
2. **Tab 2:** run the activity.
3. Press `Ctrl+C` in tab 1 once the activity finished.

| # | Capture | Activity | Command |
|---|---|---|---|
| 1 | `01-baseline.pcap` | Normal traffic baseline, capture limited to traffic to and from pfSense | `sudo tcpdump -i eth0 -w 01-baseline.pcap host 192.168.1.1` |
| 2 | `02-nmap-syn.pcap` | Nmap SYN scan | `sudo nmap -sS 192.168.1.1` |
| 3 | `03-nmap-sv.pcap` | Nmap service and version scan | `sudo nmap -sV --script=http-title 192.168.1.1` |
| 4 | `04-nikto.pcap` | Nikto web scan | `nikto -h http://192.168.1.1` |

## Findings

| Capture | Total packets | Key observation |
|---|---|---|
| 1. Baseline | 28 | Normal ARP, TCP handshakes and a few small HTTP exchanges |
| 2. Nmap SYN scan | 2,014 | Rapid 58-byte SYN probes, microseconds apart; 3 open ports found (53, 80, 443) |
| 3. Nmap service scan | 2,307 | Port sweep plus 18 HTTP packets carrying Nmap-specific probes |
| 4. Nikto | 24,980 | 8,172 HTTP requests, 5 to 10 ms apart; 8,144 answered with a 301 redirect |

### 1. Baseline (28 packets)
A small, quiet file: an ARP exchange to find pfSense, then a few TCP handshakes and HTTP messages. This is the reference point for what ordinary traffic looks like. The capture used a `host 192.168.1.1` filter, so only traffic to and from pfSense was recorded.

The Protocol Hierarchy view (Statistics > Protocol Hierarchy, no display filter) shows the full mix of protocols in the 28 packets. Filtering on `http` alone leaves just 2 packets, a request and its reply, so the HTTP part of a normal session is tiny compared with what the scans produce.

![Baseline capture in the terminal](screenshots/01-baseline-capture.png)
![Baseline in Wireshark](screenshots/01-baseline-wireshark.png)
![Baseline protocol hierarchy](screenshots/01-baseline-protocol-hierarchy.png)

### 2. Nmap SYN scan (2,014 packets)
- Filter used: `tcp.flags.syn == 1 && tcp.flags.ack == 0`
- Kali sends a stream of identical 58-byte `[SYN]` packets to many different destination ports, with `Win=1024` and `MSS=1460`. These repeated values are Nmap's default probe fingerprint.
- The probes are only microseconds apart, which is far faster than any person or browser.
- Nmap uses more than one source port: a short discovery burst first (source port 43874), then the main sweep (source port 43876).
- Open ports are shown by `[SYN, ACK]` replies (filter `tcp.flags.syn == 1 && tcp.flags.ack == 1`). There were **6 SYN-ACK packets but only 3 distinct open ports (53 DNS, 80 HTTP, 443 HTTPS)**, because Nmap re-probes ports and port 443 answered several times. This matches the services pfSense runs.

![Nmap SYN scan output](screenshots/02-nmap-syn-scan.png)
![SYN probes in Wireshark](screenshots/02-nmap-syn-wireshark.png)
![Open ports (SYN-ACK replies)](screenshots/02-nmap-syn-open-ports.png)

### 3. Nmap service scan (2,307 packets)
- The file contains a port sweep (the `-sV` option scans first) plus **18 HTTP packets** (filter `http`).
- The HTTP probes carry Nmap's own markers: `GET /nmaplowercheck<number>`, `GET /HNAP1`, `GET /evox/about` and `POST /sdk`. These are fingerprinting requests for routers and other devices, not paths a real user would request.
- pfSense answered with `301 Moved Permanently`, redirecting HTTP to HTTPS.
- Compared with capture 2, this scan sends real application data, not just connection attempts, so it is much easier for an IDS to recognise.

![Nmap service scan output](screenshots/03-nmap-service-scan.png)
![Nmap HTTP probes in Wireshark](screenshots/03-nmap-sv-wireshark.png)

### 4. Nikto (24,980 packets)
- Nikto reported 8,189 requests; the capture shows **8,172 HTTP requests** (filter `http.request`), about a third of all packets.
- Requests arrive 5 to 10 ms apart and ask for paths a normal user would never visit: `/server-status`, `/trace.axd`, `/nosuchfile.asp`, `/localstart.asp`, `/cgi-bin/`, `/cgi-sys/`, `/cgi-914/`, `/cgi-915/`, `/htbin/`, `/scripts/`, `/cgi-win/`.
- `/nosuchfile.asp` and `/nosuchfile.aspx` are Nikto's test of how a server answers a missing page, a well-known Nikto signature.
- **8,144 of the requests (about 99.7%) received `301 Moved Permanently`** (filter `http.response.code == 301`).

![Nikto scan output](screenshots/04-nikto-scan.png)
![Nikto requests in Wireshark](screenshots/04-nikto-wireshark.png)
![301 responses to Nikto](screenshots/04-nikto-301-responses.png)

## Lessons learned

1. **Scans have a clear shape on the wire.** A SYN scan is thousands of tiny, identical packets with no data. A service scan adds odd HTTP requests with tool-specific paths. Nikto is a huge volume of HTTP requests to non-existent paths. These patterns are what IDS signatures are built on.
2. **Packet count is not the same as ports found.** 6 SYN-ACK packets meant only 3 open ports, so counts need interpreting, not just reading off.
3. **A redirect can neutralise a scan.** pfSense redirects every HTTP request to HTTPS, so Nikto's 8,000+ requests mostly received the same 301 and never reached real content. A scan of port 80 here only tests the redirect. A proper assessment would also scan `https://192.168.1.1`.
4. **Control for background noise.** Closing Firefox and the other VMs kept the captures clean and the counts meaningful.
5. **Name files carefully.** One capture was saved under the wrong name (`03-nmap-syn.pcap`) and Wireshark could not find it later. I renamed it `03-nmap-sv.pcap` to match the plan.
6. **Use a clean screenshot method.** Photos of the screen cut off Wireshark's status bar, which holds the packet counts. Capturing from the host (Win + Shift + S) kept the counts visible.

## Link to detection

The same scanning activity can be detected by an IDS. In my companion Suricata IDS/IPS project on pfSense, a Nikto scan from this Kali VM triggered priority-1 `ET EXPLOIT` alerts, and the packet-level patterns documented here are what those signatures match.

## Repository layout

```
.
├── README.md
├── captures/
│   ├── 01-baseline.pcap
│   ├── 02-nmap-syn.pcap
│   ├── 03-nmap-sv.pcap
│   └── 04-nikto.pcap
└── screenshots/
    ├── 01-baseline-capture.png
    ├── 01-baseline-wireshark.png
    ├── 01-baseline-protocol-hierarchy.png
    ├── 02-nmap-syn-scan.png
    ├── 02-nmap-syn-wireshark.png
    ├── 02-nmap-syn-open-ports.png
    ├── 03-nmap-service-scan.png
    ├── 03-nmap-sv-wireshark.png
    ├── 04-nikto-scan.png
    ├── 04-nikto-wireshark.png
    └── 04-nikto-301-responses.png
```

## Disclaimer

For educational use in a private lab only. Scanning networks or systems you do not own is illegal in many places.
