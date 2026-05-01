#!/usr/bin/env python3
"""
STUN Protocol Parser - Detect and parse STUN packets
"""

from scapy.all import UDP, IP

STUN_MAGIC = b'\x21\x12\xA4\x42'

def is_stun_packet(pkt):
    """
    Check if packet contains a valid STUN message.
    """
    if not hasattr(pkt, 'load') or len(pkt.load) < 20:
        return False
    magic = pkt.load[4:8]
    return magic == STUN_MAGIC

def parse_stun_packet(pkt):
    """
    Parse STUN packet and extract relevant information.
    Returns dict with parsed data or None if invalid.
    """
    data = pkt.load
    if len(data) < 20:
        return None

    msg_type = int.from_bytes(data[0:2], 'big')
    msg_len = int.from_bytes(data[2:4], 'big')
    magic = data[4:8]
    tid = data[8:20]

    if magic != STUN_MAGIC:
        return None

    # Parse attributes
    attrs = parse_attributes(data[20:], msg_len)

    # Extract addresses
    result = {
        'packet_src_ip': pkt.src,
        'packet_dst_ip': pkt.dst,
        'packet_src_port': pkt[UDP].sport,
        'packet_dst_port': pkt[UDP].dport,
        'msg_type': msg_type,
        'tid': tid.hex(),
        'mapped_address': None,
        'xor_mapped_address': None,
        'source_address': None,
        'response_origin': None,
        'other_address': None
    }

    if 0x0001 in attrs:  # MAPPED-ADDRESS
        result['mapped_address'] = parse_address(attrs[0x0001])
    if 0x0020 in attrs:  # XOR-MAPPED-ADDRESS
        result['xor_mapped_address'] = parse_xor_address(attrs[0x0020], tid)
    if 0x0004 in attrs:  # SOURCE-ADDRESS
        result['source_address'] = parse_address(attrs[0x0004])
    if 0x802b in attrs:  # RESPONSE-ORIGIN
        result['response_origin'] = parse_address(attrs[0x802b])
    if 0x0005 in attrs:  # OTHER-ADDRESS
        result['other_address'] = parse_address(attrs[0x0005])

    return result

def parse_attributes(data, msg_len):
    """
    Parse STUN attributes from message body.
    """
    attrs = {}
    offset = 0
    while offset < msg_len:
        if offset + 4 > len(data):
            break
        attr_type = int.from_bytes(data[offset:offset+2], 'big')
        attr_len = int.from_bytes(data[offset+2:offset+4], 'big')
        offset += 4
        if offset + attr_len > len(data):
            break
        value = data[offset:offset + attr_len]
        offset += attr_len
        # Padding to 4 bytes
        padding = (4 - (attr_len % 4)) % 4
        offset += padding
        attrs[attr_type] = value
    return attrs

def parse_address(value):
    """
    Parse IPv4 address from STUN attribute value.
    """
    if len(value) < 8:
        return None
    family = value[1]
    if family == 1:  # IPv4
        port = int.from_bytes(value[2:4], 'big')
        ip = '.'.join(str(b) for b in value[4:8])
        return {'ip': ip, 'port': port}
    return None

def parse_xor_address(value, tid):
    """
    Parse XOR-encoded IPv4 address from STUN attribute value.
    """
    if len(value) < 8:
        return None
    family = value[1]
    if family == 1:  # IPv4
        port = int.from_bytes(value[2:4], 'big') ^ 0x2112
        ip_bytes = value[4:8]
        xor_key = STUN_MAGIC + tid[:4]
        ip = []
        for i in range(4):
            ip.append(ip_bytes[i] ^ xor_key[i])
        ip_str = '.'.join(str(b) for b in ip)
        return {'ip': ip_str, 'port': port}
    return None