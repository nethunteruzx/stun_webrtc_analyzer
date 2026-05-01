#!/usr/bin/env python3
"""
Output Module - CLI and JSON output for analysis results
"""

def output_cli(data):
    """
    Output results to CLI.
    """
    print("STUN/WebRTC Traffic Analysis Results:")
    print("=" * 50)

    for item in data:
        resp = item['response']
        candidate_ip = resp.get('candidate_ip')
        candidate_type = resp.get('candidate_type', 'unknown')
        confidence = resp.get('confidence', 'low')
        nat_type = resp.get('nat_type', 'unknown')

        if candidate_ip:
            print(f"Detected Candidate: {candidate_ip}:{resp.get('candidate_port', 'N/A')}")
            print(f"  Type: {candidate_type} | Confidence: {confidence} | NAT: {nat_type}")

            if resp.get('ip_exposure'):
                print(f"  IP Exposure: Real public IP {resp['exposed_ip']} revealed")

            if item.get('is_p2p_candidate'):
                print(f"  Potential P2P: Connection to non-server endpoint")

            print(f"  Session: {item['session_key']}")
            print()

def output_json(data, filename=None):
    """
    Output results in JSON format.
    """
    import json

    # Simplify data for JSON
    json_data = []
    for item in data:
        json_item = {
            'session': item['session_key'],
            'candidate_ip': item['response'].get('candidate_ip'),
            'candidate_type': item['response'].get('candidate_type'),
            'confidence': item['response'].get('confidence'),
            'nat_type': item['response'].get('nat_type'),
            'ip_exposure': item['response'].get('ip_exposure'),
            'exposed_ip': item['response'].get('exposed_ip'),
            'is_p2p_candidate': item.get('is_p2p_candidate')
        }
        json_data.append(json_item)

    if filename:
        with open(filename, 'w') as f:
            json.dump(json_data, f, indent=2)
        print(f"Results saved to {filename}")
    else:
        print(json.dumps(json_data, indent=2))