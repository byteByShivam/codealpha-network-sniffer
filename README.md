# Network Traffic Analyzer

A Python command-line network sniffer built with Scapy for learning packet capture and protocol analysis in an authorized lab.

It captures packets from a selected network interface, prints a structured summary, and can save the captured packets in PCAP format for inspection with Wireshark.

## Features

- Live packet capture with an optional interface and packet limit
- IPv4, IPv6, Ethernet and ARP metadata
- TCP, UDP and ICMP identification
- TCP ports and flags
- DNS query names and response records
- Port-based application hints for common HTTP/TLS ports
- Short hexadecimal payload preview, configurable or disabled
- BPF capture filters
- Optional PCAP export
- Unit tests using locally constructed sample packets

> Application labels based on port numbers are hints, not protocol validation. For example, port 443 does not prove that a packet contains TLS. Payload previews can contain sensitive data.

## Project layout

```text
Network_Traffic_Analyzer/
├── captures/
│   └── .gitkeep
├── tests/
│   ├── __init__.py
│   └── test_packet_analyzer.py
├── packet_analyzer.py
├── sniffer.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Requirements

- Python 3.9 or newer
- Scapy 2.5+
- Linux is recommended for the live-capture examples
- Root/administrator privileges or suitable packet-capture capabilities may be required

## Installation

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

On Kali Linux, if packet capture reports a missing libpcap/Npcap dependency, install the platform's packet-capture library using its package manager.

## Find the correct interface

Do not assume the interface is named `eth0`. List interfaces with:

```bash
ip -br link
```

Use the interface connected to your own lab network. Scapy can also use its platform default when `-i` is omitted.

## Usage

Capture 20 packets:

```bash
sudo .venv/bin/python sniffer.py -i eth0 -c 20
```

Capture TCP traffic only:

```bash
sudo .venv/bin/python sniffer.py -i eth0 -c 20 -f "tcp"
```

Capture DNS traffic:

```bash
sudo .venv/bin/python sniffer.py -i eth0 -c 30 -f "udp port 53"
```

Capture ICMP traffic:

```bash
sudo .venv/bin/python sniffer.py -i eth0 -c 10 -f "icmp"
```

Run continuously until Ctrl+C:

```bash
sudo .venv/bin/python sniffer.py -i eth0 -c 0
```

Choose a PCAP filename:

```bash
sudo .venv/bin/python sniffer.py -i eth0 -c 25 -o captures/lab_session.pcap
```

Display packet summaries without saving a PCAP:

```bash
sudo .venv/bin/python sniffer.py -i eth0 -c 20 --no-pcap
```

Disable payload previews:

```bash
sudo .venv/bin/python sniffer.py -i eth0 -c 20 --payload-bytes 0
```

Replace `eth0` with the interface name found on your own machine.

## Run the tests

The tests construct sample packets locally; they do not capture live traffic:

```bash
python -m unittest discover -s tests -v
```

## Inspect a capture

Open a capture in Wireshark:

```bash
wireshark captures/lab_session.pcap
```

You can also inspect it from Wireshark's GUI using **File → Open**.

## Notes and limitations

- Capturing traffic generally requires elevated privileges or configured capture capabilities.
- BPF filter support depends on the platform's packet-capture backend.
- HTTP/TLS labels are inferred from port numbers and do not inspect or validate application-layer encryption.
- DNS parsing handles common single-question queries and resource-record answers; unusual or malformed DNS packets may not expose every record.
- The analyzer displays a bounded hexadecimal payload preview. Do not publish packet output or PCAP files without checking for credentials, tokens, personal data, and other sensitive content.
- This is a learning tool, not a production IDS or a substitute for Wireshark or dedicated network monitoring systems.

## Authorized use

Use this tool only on networks and devices you own or are explicitly authorized to monitor. Do not capture other people's traffic without permission.

## Internship task

- **Program:** CodeAlpha Cyber Security Internship
- **Project:** Task 1 — Basic Network Sniffer
- **Language:** Python
- **Domain:** Cyber Security / Network Security
