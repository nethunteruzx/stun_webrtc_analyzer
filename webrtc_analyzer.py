#!/usr/bin/env python3
"""
WebRTC Analyzer - Detect ICE candidates and classify types
"""

def analyze_webrtc(intelligence):
    """
    Analyze STUN data for WebRTC ICE candidate classification.
    """
    for item in intelligence:
        # Classify candidate type based on STUN attributes
        if item.get('xor_mapped_address'):
            item['candidate_type'] = 'srflx'  # Server reflexive
            item['candidate_ip'] = item['xor_mapped_address']['ip']
            item['candidate_port'] = item['xor_mapped_address']['port']
            item['confidence'] = 'high'
        elif item.get('mapped_address'):
            item['candidate_type'] = 'srflx'  # Assuming mapped is also reflexive
            item['candidate_ip'] = item['mapped_address']['ip']
            item['candidate_port'] = item['mapped_address']['port']
            item['confidence'] = 'medium'
        elif item.get('response_origin'):
            item['candidate_type'] = 'relay'  # TURN relay
            item['candidate_ip'] = item['response_origin']['ip']
            item['candidate_port'] = item['response_origin']['port']
            item['confidence'] = 'high'
        else:
            item['candidate_type'] = 'unknown'
            item['confidence'] = 'low'

        # Detect real IP exposure
        if item.get('candidate_ip') and item['packet_src_ip'] != item['candidate_ip']:
            item['ip_exposure'] = True
            item['exposed_ip'] = item['candidate_ip']
        else:
            item['ip_exposure'] = False

        # Basic NAT type inference
        if item.get('mapped_address') and item.get('xor_mapped_address'):
            if item['mapped_address']['ip'] == item['xor_mapped_address']['ip']:
                item['nat_type'] = 'cone'
            else:
                item['nat_type'] = 'symmetric'
        else:
            item['nat_type'] = 'unknown'

    return intelligence