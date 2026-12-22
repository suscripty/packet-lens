# Packet Lens

A command-line packet sniffer that reads PCAP capture files or listens on a raw socket. It decodes Ethernet, IPv4, TCP and UDP headers and displays a summary of network traffic.

**Built for:** Workora Cyber Security – Task 7 (Network Packet Sniffer)

![The tool running in a terminal](screenshot_summary.png)

## What it does

- Reads PCAP capture files from tcpdump or Wireshark.
- Listens to live network traffic through a raw socket, with administrator permissions.
- Decodes Ethernet headers, including VLAN tags.
- Reads IPv4 header fields, options and fragments.
- Decodes TCP and UDP ports, flags and payloads.
- Checks IPv4 headers using the RFC 1071 checksum.
- Identifies DNS names and answers, TLS server names, HTTP request lines and NTP times.
- Displays packet payloads in hexadecimal and readable text.
- Supports filtering by protocol, port or address.
- Provides traffic statistics, including protocols, ports, senders and TCP flags.
- Saves packet information and summaries to log files.

## Requirements

- Python 3.10 or newer.
- No additional Python packages are required.

Live packet capture requires administrator permissions on Windows or suitable privileges on Linux.

## How to run

Run these commands from the project folder.

### 1. Read a practice capture

```bash
python sniff.py data/office.pcap
```

### 2. Display only the traffic summary

```bash
python sniff.py data/office.pcap --summary
```

### 3. Filter web traffic

```bash
python sniff.py data/office.pcap --port 80 --payload 64
```

### 4. Save packet information to a log file

```bash
python sniff.py data/office.pcap --payload 32 --log office-log.txt
```

### 5. Listen to live network traffic

```bash
python sniff.py --live --seconds 20 --log live-log.txt
```

Run live capture only on a network you own or have permission to monitor.

### 6. Run the project checks

```bash
python check.py
```

## How I tested it

- I ran `python check.py` and all 16 checks passed.
- I also tested the practice PCAP file using the summary and packet logging options to check packet decoding and log output.

## Captures and privacy

The `office-log.txt` file is generated from the provided practice capture. Its internet addresses use ranges reserved for documentation.

Live packet captures and their logs may contain private network information. I only use live capture on my own computer or a network where I have permission. The `.gitignore` file helps prevent private capture files and logs from being added to the repository.

## What this project taught me

While building this project, I learned how network packets are structured and how Ethernet, IPv4, TCP and UDP work together. Understanding packet headers, checksums and different packet lengths was challenging for me. Next, I would like to improve my knowledge of network analysis and build more cybersecurity tools.