import unittest

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, IPv6, TCP, UDP, ICMP, Raw, ARP

from packet_analyzer import analyze_packet


class PacketAnalyzerTests(unittest.TestCase):
    def test_ipv4_tcp_and_payload(self):
        packet = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.0.2.10", dst="198.51.100.20")
            / TCP(sport=51515, dport=443, flags="S")
            / Raw(load=b"sample-data")
        )
        result = analyze_packet(packet)
        self.assertEqual(result["network_protocol"], "IPv4")
        self.assertEqual(result["transport_protocol"], "TCP")
        self.assertEqual(result["source_ip"], "192.0.2.10")
        self.assertEqual(result["destination_port"], 443)
        self.assertEqual(result["application_hint"], "TLS (port 443; inferred)")
        self.assertEqual(result["payload_preview_hex"], b"sample-data".hex())

    def test_ipv6_udp(self):
        packet = IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP(sport=53000, dport=53)
        result = analyze_packet(packet)
        self.assertEqual(result["network_protocol"], "IPv6")
        self.assertEqual(result["transport_protocol"], "UDP")
        self.assertEqual(result["destination_ip"], "2001:db8::2")

    def test_dns_query(self):
        packet = (
            IP(src="192.0.2.1", dst="192.0.2.53")
            / UDP(sport=53000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.test"))
        )
        result = analyze_packet(packet)
        self.assertEqual(result["application_hint"], "DNS")
        self.assertEqual(result["dns_query"], "example.test")

    def test_dns_answer(self):
        packet = (
            IP(src="192.0.2.53", dst="192.0.2.1")
            / UDP(sport=53, dport=53000)
            / DNS(
                qr=1,
                an=DNSRR(rrname="example.test", type="A", rdata="192.0.2.25"),
            )
        )
        result = analyze_packet(packet)
        self.assertEqual(len(result["dns_answers"]), 1)
        self.assertEqual(result["dns_answers"][0]["value"], "192.0.2.25")

    def test_icmp_and_arp(self):
        icmp_result = analyze_packet(IP(src="192.0.2.1", dst="192.0.2.2") / ICMP())
        self.assertEqual(icmp_result["transport_protocol"], "ICMP")

        arp_result = analyze_packet(ARP(psrc="192.0.2.1", pdst="192.0.2.2"))
        self.assertEqual(arp_result["network_protocol"], "ARP")
        self.assertEqual(arp_result["destination_ip"], "192.0.2.2")

    def test_payload_can_be_disabled(self):
        packet = IP() / TCP() / Raw(load=b"private-example")
        result = analyze_packet(packet, payload_limit=0)
        self.assertIsNone(result["payload_preview_hex"])


if __name__ == "__main__":
    unittest.main()
