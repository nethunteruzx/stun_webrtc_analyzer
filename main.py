#!/usr/bin/env python3
"""
STUN/WebRTC Traffic Analyzer - Main Entry Point
"""

import argparse
import sys
import os

# Add current directory to path for imports
sys.path.insert(0, os.path.dirname(__file__))

from capture import capture_live, capture_pcap
from stun_parser import is_stun_packet, parse_stun_packet
from webrtc_analyzer import analyze_webrtc
from correlation import correlate_data
from output import output_cli, output_json

def main():
    print("CYBERPUNK")
    print("Telegram @cyberpunk_is")
    print("Instagram instagram.com/cyberPunk_is")
    print("Aloqa admini @cyberPunk_mix")
    print("https://dzen.ru/cyberpunk_is")
    print("github github.com/nethunteruzx")
    print()

    parser = argparse.ArgumentParser(
        description="STUN/WebRTC Traffic Analyzer - Detect real IP exposure and P2P connections"
    )
    parser.add_argument(
        '--interface', '-i',
        help='Network interface for live capture (e.g., eth0)'
    )
    parser.add_argument(
        '--pcap', '-p',
        help='PCAP file to analyze'
    )
    parser.add_argument(
        '--json', '-j',
        action='store_true',
        help='Output results in JSON format'
    )
    parser.add_argument(
        '--output', '-o',
        help='Output file for JSON (default: stdout)'
    )

    args = parser.parse_args()

    if not args.interface and not args.pcap:
        parser.error("Must specify --interface for live capture or --pcap for file analysis")

    # Capture packets
    packets = []
    if args.interface:
        print(f"Capturing live traffic on interface: {args.interface}")
        packets = capture_live(args.interface)
    elif args.pcap:
        print(f"Analyzing PCAP file: {args.pcap}")
        packets = capture_pcap(args.pcap)

    # Analyze packets
    intelligence = []
    for pkt in packets:
        if is_stun_packet(pkt):
            stun_data = parse_stun_packet(pkt)
            if stun_data:
                intelligence.append(stun_data)

    # WebRTC analysis
    webrtc_data = analyze_webrtc(intelligence)

    # Correlation
    correlated = correlate_data(webrtc_data)

    # Output
    if args.json:
        output_json(correlated, args.output)
    else:
        output_cli(correlated)

if __name__ == "__main__":
    main()