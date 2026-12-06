"""Packet metadata extraction helpers for the Network Traffic Analyzer."""

from datetime import datetime, timezone

from scapy.all import ARP, DNS, DNSRR, Ether, IP, IPv6, TCP, UDP, ICMP, Raw


def _decode_dns_name(value):
    """Decode a Scapy DNS name without failing on malformed byte sequences."""
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip(".")
    return str(value).rstrip(".")


def _iter_dns_records(first_record):
    """Walk Scapy's linked DNS resource-record payloads."""
    current = first_record
    seen = set()

    while isinstance(current, DNSRR) and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.payload


def _application_hint(packet, transport, source_port, destination_port):
    """Return a port-based hint; it is not deep protocol verification."""
    if DNS in packet:
        return "DNS"

    ports = {source_port, destination_port}
    if transport == "TCP":
        if 443 in ports:
            return "TLS (port 443; inferred)"
        if 80 in ports:
            return "HTTP (port 80; inferred)"
        if 8080 in ports:
            return "HTTP-alt (port 8080; inferred)"
    elif transport == "UDP" and 443 in ports:
        return "QUIC/UDP 443 (inferred)"

    return "Unknown"


def analyze_packet(packet, payload_limit=64):
    """Extract useful metadata from one Scapy packet.

    Payload bytes are represented as a short hexadecimal preview. This avoids
    printing arbitrary binary data, but previews can still contain sensitive
    information and should not be shared without review.
    """
    timestamp = getattr(packet, "time", None)
    if timestamp is None:
        timestamp_text = datetime.now(timezone.utc).astimezone().isoformat(
            timespec="milliseconds"
        )
    else:
        timestamp_text = datetime.fromtimestamp(float(timestamp)).astimezone().isoformat(
            timespec="milliseconds"
        )

    info = {
        "timestamp": timestamp_text,
        "packet_size": len(packet),
        "source_mac": None,
        "destination_mac": None,
        "network_protocol": "Unknown",
        "transport_protocol": "Unknown",
        "application_hint": "Unknown",
        "source_ip": None,
        "destination_ip": None,
        "source_port": None,
        "destination_port": None,
        "tcp_flags": None,
        "dns_query": None,
        "dns_answers": [],
        "payload_preview_hex": None,
    }

    if Ether in packet:
        info["source_mac"] = packet[Ether].src
        info["destination_mac"] = packet[Ether].dst

    if ARP in packet:
        layer = packet[ARP]
        info.update(
            network_protocol="ARP",
            source_ip=layer.psrc or None,
            destination_ip=layer.pdst or None,
        )
    elif IP in packet:
        layer = packet[IP]
        info.update(
            network_protocol="IPv4",
            source_ip=layer.src,
            destination_ip=layer.dst,
        )
    elif IPv6 in packet:
        layer = packet[IPv6]
        info.update(
            network_protocol="IPv6",
            source_ip=layer.src,
            destination_ip=layer.dst,
        )

    if TCP in packet:
        layer = packet[TCP]
        info.update(
            transport_protocol="TCP",
            source_port=int(layer.sport),
            destination_port=int(layer.dport),
            tcp_flags=str(layer.flags),
        )
    elif UDP in packet:
        layer = packet[UDP]
        info.update(
            transport_protocol="UDP",
            source_port=int(layer.sport),
            destination_port=int(layer.dport),
        )
    elif ICMP in packet:
        info["transport_protocol"] = "ICMP"

    info["application_hint"] = _application_hint(
        packet,
        info["transport_protocol"],
        info["source_port"],
        info["destination_port"],
    )

    if DNS in packet:
        dns = packet[DNS]
        info["application_hint"] = "DNS"
        if dns.qd is not None:
            info["dns_query"] = _decode_dns_name(getattr(dns.qd, "qname", None))

        for answer in _iter_dns_records(dns.an):
            info["dns_answers"].append({
                "name": _decode_dns_name(answer.rrname),
                "type": int(answer.type),
                "value": str(answer.rdata),
            })

    if Raw in packet and payload_limit > 0:
        payload = bytes(packet[Raw].load)
        info["payload_preview_hex"] = payload[:payload_limit].hex()

    return info


def display_packet(packet_info):
    """Print a compact, readable packet summary."""
    print("\n" + "-" * 68)
    print("NETWORK PACKET SUMMARY")
    print("-" * 68)
    for key, value in packet_info.items():
        print(f"{key.replace('_', ' ').title():27}: {value}")
    print("-" * 68)
