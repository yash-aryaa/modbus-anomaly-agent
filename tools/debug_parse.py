#!/usr/bin/env python3
"""
Debug script to test PCAP parsing.
"""

from pathlib import Path
from capture.pcap_loader import load_pcap
from protocols.modbus.parser import parse_modbus_packet, ParseError


def debug():
    pcap_path = Path(__file__).parent.parent / 'sample_pcaps' / 'test_modbus.pcap'
    
    if not pcap_path.exists():
        print(f"PCAP not found: {pcap_path}")
        print("Run: python tools/pcap_generator.py")
        return
    
    print(f"Loading PCAP: {pcap_path}")
    pcap = load_pcap(str(pcap_path))
    print(f"Error: {pcap.error}")
    print(f"Stats: {pcap.stats}")
    print(f"Total packets: {len(pcap.packets)}")
    
    for pkt in pcap.packets:
        print(f"\nPacket {pkt.index}: {pkt.source_ip}:{pkt.source_port} -> {pkt.dest_ip}:{pkt.dest_port}")
        print(f"  Hash: {pkt.packet_hash}")
        print(f"  Raw bytes length: {len(pkt.raw_bytes)}")
        
        parsed = parse_modbus_packet(pkt)
        if parsed:
            print(f"  Parsed as Modbus: TX={parsed.transaction_id}, Unit={parsed.unit_id}, FC={parsed.function_code}")
        else:
            print(f"  NOT Modbus TCP")
    
    print(f"\n\nTotal Modbus packets found: {sum(1 for p in pcap.packets if p.source_port == 502 or p.dest_port == 502)}")


if __name__ == '__main__':
    debug()