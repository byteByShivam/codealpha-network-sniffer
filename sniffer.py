"""Command-line packet capture utility using Scapy."""

import argparse
import os
import sys
from datetime import datetime

from scapy.all import sniff, wrpcap
from scapy.error import Scapy_Exception

from packet_analyzer import analyze_packet, display_packet


def build_parser():
    parser = argparse.ArgumentParser(
        description="Capture and summarize traffic on an authorized network."
    )
    parser.add_argument(
        "-i", "--interface", default=None,
        help="Capture interface (default: Scapy's platform default)"
    )
    parser.add_argument(
        "-c", "--count", type=int, default=20,
        help="Number of packets to capture; use 0 for continuous capture (default: 20)"
    )
    parser.add_argument(
        "-f", "--filter", dest="packet_filter", default=None,
        help="BPF filter, for example: 'tcp', 'udp port 53', or 'icmp'"
    )
    parser.add_argument(
        "-o", "--output", default=None,
        help="PCAP output path (default: captures/session_TIMESTAMP.pcap)"
    )
    parser.add_argument(
        "--no-pcap", action="store_true",
        help="Display packet summaries without writing a PCAP file"
    )
    parser.add_argument(
        "--payload-bytes", type=int, default=64,
        help="Maximum payload preview length in bytes (default: 64; use 0 to disable)"
    )
    return parser


def start_sniffer(interface, count, packet_filter, output_file, save_pcap=True,
                  payload_bytes=64):
    captured_packets = []

    def handle_packet(packet):
        captured_packets.append(packet)
        display_packet(analyze_packet(packet, payload_limit=payload_bytes))

    print("\n" + "=" * 58)
    print("             NETWORK TRAFFIC ANALYZER")
    print("=" * 58)
    print(f"Interface       : {interface or 'Default'}")
    print(f"Packet limit    : {count if count else 'Unlimited'}")
    print(f"BPF filter      : {packet_filter or 'None'}")
    print(f"PCAP output     : {output_file if save_pcap else 'Disabled'}")
    print("=" * 58)
    print("[*] Capturing. Press CTRL+C to stop.\n")

    try:
        sniff(
            iface=interface,
            count=count,
            filter=packet_filter,
            prn=handle_packet,
            store=False,
        )
    except KeyboardInterrupt:
        print("\n[!] Capture stopped by user.")
    except (PermissionError, Scapy_Exception, OSError) as error:
        print(f"\n[ERROR] Capture failed: {error}", file=sys.stderr)
        return 1
    except Exception as error:
        print(f"\n[ERROR] Unexpected capture error: {error}", file=sys.stderr)
        return 1

    if save_pcap and captured_packets:
        try:
            directory = os.path.dirname(os.path.abspath(output_file))
            os.makedirs(directory, exist_ok=True)
            wrpcap(output_file, captured_packets)
            print(f"\n[+] Saved {len(captured_packets)} packets to: {output_file}")
        except (OSError, Scapy_Exception) as error:
            print(f"\n[ERROR] Could not write PCAP: {error}", file=sys.stderr)
            return 1
    elif not captured_packets:
        print("\n[*] No packets were captured.")

    print("[*] Analyzer finished.")
    return 0


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.count < 0:
        parser.error("Packet count cannot be negative.")
    if args.payload_bytes < 0:
        parser.error("--payload-bytes cannot be negative.")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_file = args.output or f"captures/session_{timestamp}.pcap"

    return start_sniffer(
        interface=args.interface,
        count=args.count,
        packet_filter=args.packet_filter,
        output_file=output_file,
        save_pcap=not args.no_pcap,
        payload_bytes=args.payload_bytes,
    )


if __name__ == "__main__":
    raise SystemExit(main())
