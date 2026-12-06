#!/usr/bin/env python3
"""
Synthetic Modbus TCP PCAP Generator using dpkt.
Ensures generated packets are perfectly compliant with dpkt's own parser.
"""

import dpkt
import time
import struct
from pathlib import Path

def create_modbus_pcap(output_path: str):
    """Generate a PCAP file with synthetic Modbus TCP traffic."""
    with open(output_path, 'wb') as f:
        writer = dpkt.pcap.Writer(f)
        
        base_ts = time.time()
        
        # Test Case 1: Read Coils (FC1) Request
        # MBAP: TransID=1, ProtoID=0, Len=6, UnitID=1
        # PDU: FC=1, Addr=0, Count=10
        mbap = struct.pack('>HHHB', 1, 0, 6, 1)
        pdu = struct.pack('>BHH', 1, 0, 10)
        payload = mbap + pdu
        
        # Build Packet
        tcp = dpkt.tcp.TCP(
            sport=50200, dport=502, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
            seq=1000, ack=2000, data=payload
        )
        ip = dpkt.ip.IP(
            src=b'\xc0\xa8\x01\x64', # 192.168.1.100
            dst=b'\xc0\xa8\x01\x01', # 192.168.1.1
            p=dpkt.ip.IP_PROTO_TCP, data=tcp
        )
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(
            src=b'\x00\x16\x3e\x00\x00\x01',
            dst=b'\x00\x16\x3e\x00\x00\x02',
            type=dpkt.ethernet.ETH_TYPE_IP, data=ip
        )
        
        writer.writepkt(eth, base_ts)
        
        # Test Case 2: Read Coils (FC1) Response
        # MBAP: TransID=1, ProtoID=0, Len=5, UnitID=1
        # PDU: FC=1, ByteCount=2, Data=0x01 0x00
        mbap = struct.pack('>HHHB', 1, 0, 5, 1)
        pdu = struct.pack('>BBH', 1, 2, 0x01)
        payload = mbap + pdu
        
        tcp = dpkt.tcp.TCP(
            sport=502, dport=50200, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
            seq=2000, ack=1007, data=payload
        )
        ip = dpkt.ip.IP(
            src=b'\xc0\xa8\x01\x01', dst=b'\xc0\xa8\x01\x64',
            p=dpkt.ip.IP_PROTO_TCP, data=tcp
        )
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(
            src=b'\x00\x16\x3e\x00\x00\x02',
            dst=b'\x00\x16\x3e\x00\x00\x01',
            type=dpkt.ethernet.ETH_TYPE_IP, data=ip
        )
        
        writer.writepkt(eth, base_ts + 0.1)

        # Test Case 3: Write Single Coil (FC5) Request
        # MBAP: TransID=2, ProtoID=0, Len=6, UnitID=1
        # PDU: FC=5, Addr=0, Val=0xFF00
        mbap = struct.pack('>HHHB', 2, 0, 6, 1)
        pdu = struct.pack('>BHH', 5, 0, 0xFF00)
        payload = mbap + pdu
        
        tcp = dpkt.tcp.TCP(
            sport=50201, dport=502, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
            seq=1007, ack=2008, data=payload
        )
        ip = dpkt.ip.IP(
            src=b'\xc0\xa8\x01\x64', dst=b'\xc0\xa8\x01\x01',
            p=dpkt.ip.IP_PROTO_TCP, data=tcp
        )
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(
            src=b'\x00\x16\x3e\x00\x00\x01',
            dst=b'\x00\x16\x3e\x00\x00\x02',
            type=dpkt.ethernet.ETH_TYPE_IP, data=ip
        )
        
        writer.writepkt(eth, base_ts + 0.2)

        # Test Case 4: Write Single Coil (FC5) Response
        mbap = struct.pack('>HHHB', 2, 0, 6, 1)
        pdu = struct.pack('>BHH', 5, 0, 0xFF00)
        payload = mbap + pdu
        
        tcp = dpkt.tcp.TCP(
            sport=502, dport=50201, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
            seq=2008, ack=1014, data=payload
        )
        ip = dpkt.ip.IP(
            src=b'\xc0\xa8\x01\x01', dst=b'\xc0\xa8\x01\x64',
            p=dpkt.ip.IP_PROTO_TCP, data=tcp
        )
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(
            src=b'\x00\x16\x3e\x00\x00\x02',
            dst=b'\x00\x16\x3e\x00\x00\x01',
            type=dpkt.ethernet.ETH_TYPE_IP, data=ip
        )
        
        writer.writepkt(eth, base_ts + 0.3)

        # Test Case 5: Read Holding Registers (FC3) Request
        mbap = struct.pack('>HHHB', 3, 0, 6, 1)
        pdu = struct.pack('>BHH', 3, 0, 4)
        payload = mbap + pdu
        
        tcp = dpkt.tcp.TCP(
            sport=50202, dport=502, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
            seq=1014, ack=2015, data=payload
        )
        ip = dpkt.ip.IP(
            src=b'\xc0\xa8\x01\x64', dst=b'\xc0\xa8\x01\x01',
            p=dpkt.ip.IP_PROTO_TCP, data=tcp
        )
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(
            src=b'\x00\x16\x3e\x00\x00\x01',
            dst=b'\x00\x16\x3e\x00\x00\x02',
            type=dpkt.ethernet.ETH_TYPE_IP, data=ip
        )
        
        writer.writepkt(eth, base_ts + 0.4)

    print(f"Successfully generated {output_path}")

if __name__ == "__main__":
    pcap_dir = Path("sample_pcaps")
    pcap_dir.mkdir(exist_ok=True)
    create_modbus_pcap(str(pcap_dir / "test_modbus.pcap"))