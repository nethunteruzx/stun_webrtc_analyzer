#!/usr/bin/env python3
"""
Traffic Capture Module - Capture STUN/WebRTC UDP traffic
"""

from scapy.all import sniff, rdpcap, UDP

def capture_live(interface, timeout=30):
    """
    Capture live UDP traffic from specified interface.
    Returns list of UDP packets.
    """
    packets = []

    def process_packet(pkt):
        if UDP in pkt:
            packets.append(pkt)

    print(f"Starting live capture on {interface} for {timeout} seconds...")
    sniff(iface=interface, filter="udp", prn=process_packet, timeout=timeout, store=0)
    print(f"Captured {len(packets)} UDP packets")
    return packets

def capture_pcap(filename):
    """
    Read UDP packets from PCAP file.
    Returns list of UDP packets.
    """
    all_packets = rdpcap(filename)
    udp_packets = [pkt for pkt in all_packets if UDP in pkt]
    print(f"Loaded {len(udp_packets)} UDP packets from {filename}")
    return udp_packets