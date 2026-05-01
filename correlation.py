#!/usr/bin/env python3
"""
Correlation Engine - Link STUN requests/responses and track sessions
"""

def correlate_data(data):
    """
    Correlate STUN requests and responses by transaction ID.
    Track sessions and identify potential P2P connections.
    """
    requests = {}
    responses = []
    sessions = {}

    for item in data:
        msg_type = item['msg_type']
        tid = item['tid']
        session_key = f"{item['packet_src_ip']}:{item['packet_src_port']} -> {item['packet_dst_ip']}:{item['packet_dst_port']}"

        if msg_type == 0x0001:  # Binding Request
            requests[tid] = item
        elif msg_type == 0x0101:  # Binding Success Response
            responses.append(item)

        # Track sessions
        if session_key not in sessions:
            sessions[session_key] = []
        sessions[session_key].append(item)

    correlated = []
    for resp in responses:
        tid = resp['tid']
        if tid in requests:
            req = requests[tid]
            combined = {
                'request': req,
                'response': resp,
                'session_key': f"{req['packet_src_ip']}:{req['packet_src_port']} -> {req['packet_dst_ip']}:{req['packet_dst_port']}",
                'is_p2p_candidate': is_potential_p2p(req, resp)
            }
            correlated.append(combined)

    # Identify repeated connections
    for session_key, packets in sessions.items():
        if len(packets) > 1:
            print(f"Repeated connection detected: {session_key} ({len(packets)} packets)")

    return correlated

def is_potential_p2p(req, resp):
    """
    Basic check if this might be a P2P connection (not to known STUN server).
    """
    # Known STUN server IPs (example, should be expanded)
    known_stun_ips = {
        '64.233.161.127',  # stun.l.google.com
        '74.125.250.127',  # stun1.l.google.com
        # Add more as needed
    }

    dst_ip = req['packet_dst_ip']
    if dst_ip not in known_stun_ips:
        return True
    return False