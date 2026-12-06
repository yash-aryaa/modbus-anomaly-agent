#!/usr/bin/env python3
"""
Test utilities for Modbus parser testing.

Creates synthetic PCAP files with Modbus TCP traffic for testing.
"""

import struct
from io import BytesIO
from dataclasses import dataclass


@dataclass
class SyntheticModbusPacket:
    """A synthetic Modbus TCP packet for testing."""
    transaction_id: int
    unit_id: int
    function_code: int
    data: bytes
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    is_request: bool = True  # True if request (port 502 dest), False if response


def build_modbus_tcp_packet(pkt: SyntheticModbusPacket) -> bytes:
    """
    Build a raw Modbus TCP packet with Ethernet/IP/TCP headers.
    
    This creates a minimal valid packet for testing.
    """
    # MBAP Header (6 bytes)
    mbap = struct.pack('>HHH',
        pkt.transaction_id,
        0,  # Protocol ID (always 0 for Modbus TCP)
        1 + 1 + len(pkt.data)  # Length = Unit ID (1) + Function Code (1) + Data
    )
    
    # PDU (Unit ID + Function Code + Data)
    pdu = struct.pack('>BB', pkt.unit_id, pkt.function_code) + pkt.data
    
    # TCP payload (MBAP + PDU)
    tcp_payload = mbap + pdu
    
    # IP addresses to integers
    def ip_to_int(ip: str) -> int:
        return struct.unpack('>I', pack_ip(ip))[0]
    
    def pack_ip(ip: str) -> bytes:
        return bytes(int(x) for x in ip.split('.'))
    
    def pack_port(port: int) -> bytes:
        return struct.pack('>H', port)
    
    src_ip_int = struct.unpack('>I', pack_ip(pkt.src_ip))[0]
    dst_ip_int = struct.unpack('>I', pack_ip(pkt.dst_ip))[0]
    
    # IP Header (20 bytes)
    ip_total_len = 20 + len(tcp_payload) + 20  # IP + TCP + minimal options
    ip_header = struct.pack('>BBHHHBBH4s4s',
        0x45,  # Version 4, IHL 5
        0,     # TOS
        ip_total_len,
        0x0000,  # Identification
        0x0000,  # Flags + Fragment offset
        64,      # TTL
        6,       # Protocol: TCP
        0,       # Checksum (placeholder)
        pack_ip(pkt.src_ip),
        pack_ip(pkt.dst_ip)
    )
    
    # TCP Header (20 bytes)
        tcp_seq = 1000 if pkt.is_request else 2000
        tcp_ack = 2000 if pkt.is_request else 1001
    
        # Data offset is in top 4 bits of first byte (5 = 20 bytes = 0x50)
        # SYN=0x02 for request, ACK=0x10 for response
        tcp_flags = 0x02 if pkt.is_request else 0x10
    
        # TCP header: SrcPort(2), DstPort(2), Seq(4), Ack(4), Flags(1), Window(2), Checksum(2), Urgent(2)
        tcp_header = struct.pack('>HHIIBBHHH',
            pkt.src_port,
            pkt.dst_port,
            tcp_seq,
            tcp_ack,
            0x50,  # Data offset 5 (20 bytes)
            tcp_flags,
            0x0000,  # Window size
            0x0000,  # Checksum
            0x0000   # Urgent pointer
        )
    
    # Ethernet Header (14 bytes)
    eth_header = struct.pack('>6s6sH',
        b'\x00\x16\x3e\x00\x00\x01',  # Source MAC
        b'\x00:16\x3e\x00\x02',       # Dest MAC
        0x0800                          # EtherType: IPv4
    )
    
    return eth_header + ip_header + tcp_header + tcp_payload


def ip_to_int(ip: str) -> int:
    """Convert IP string to integer."""
    return struct.unpack('>I', pack_ip(ip))[0]


def pack_ip(ip: str) -> bytes:
    """Pack IP string to 4 bytes."""
    return bytes(int(x) for x in ip.split('.'))


def pack_port(port: int) -> bytes:
    """Pack port to 2 bytes."""
    return struct.pack('>H', port)


def create_test_pcap_modbus() -> bytes:
    """
    Create a test PCAP file with sample Modbus TCP traffic.
    
    Returns raw PCAP bytes containing:
    1. Modbus TCP request: Read Coils (FC1) from 192.168.1.100:50200 to 192.168.1.1:502
    2. Modbus TCP response: Read Coils response
    3. Modbus TCP request: Write Single Coil (FC5) 
    4. Modbus TCP response: Write Single Coil response
    """
    packets = []
    
    # Test packets
    test_packets = [
        # Read Coils Request from client to server
        SyntheticModbusPacket(
            transaction_id=1,
            unit_id=1,
            function_code=1,  # Read Coils
            data=struct.pack('>HH', 0, 10),  # Starting address 0, count 10
            src_ip='192.168.1.100',
            dst_ip='192.168.1.1',
            src_port=50200,
            dst_port=502,
            is_request=True
        ),
        # Read Coils Response
        SyntheticModbusPacket(
            transaction_id=1,
            unit_id=1,
            function_code=1,
            data=b'\x02\x01',  # Byte count 2, coil values 0x01 (ON for first coil)
            src_ip='192.168.1.1',
            dst_ip='192.168.1.100',
            src_port=502,
            dst_port=50200,
            is_request=False
        ),
        # Write Single Coil Request
        SyntheticModbusPacket(
            transaction_id=2,
            unit_id=1,
            function_code=5,
            data=struct.pack('>HH', 0, 0xFF00),  # Address 0, ON
            src_ip='192.168.1.100',
            dst_ip='192.168.1.1',
            src_port=50201,
            dst_port=502,
            is_request=True
        ),
        # Write Single Coil Response
        SyntheticModbusPacket(
            transaction_id=2,
            unit_id=1,
            function_code=5,
            data=struct.pack('>HH', 0, 0xFF00),  # Same echo
            src_ip='192.168.1.1',
            dst_ip='192.168.1.100',
            src_port=502,
            dst_port=50201,
            is_request=False
        ),
        # Read Holding Registers Request
        SyntheticModbusPacket(
            transaction_id=3,
            unit_id=1,
            function_code=3,
            data=struct.pack('>HH', 40001, 4),  # Starting address (40001 = 39999 + 1 offset), count 4
            src_ip='192.168.1.100',
            dst_ip='192.168.1.1',
            src_port=50202,
            dst_port=502,
            is_request=True
        ),
    ]
    
    # Build PCAP file
    output = BytesIO()
    
    # PCAP Global Header (24 bytes)
    output.write(struct.pack('<I', 0xa1b2c3d4))  # Magic number
    output.write(struct.pack('<H', 2))           # Major version
    output.write(struct.pack('<H', 4))           # Minor version
    output.write(struct.pack('<i', 0))           # Timezone offset
    output.write(struct.pack('<I', 0))           # Timestamp accuracy
    output.write(struct.pack('<I', 65535))        # Snapshot length
    output.write(struct.pack('<I', 1))           # Link layer type: Ethernet
    
    # Write packets
    import time
    base_ts = time.time()
    for i, pkt in enumerate(test_packets):
        raw = build_modbus_tcp_packet(pkt)
        ts = struct.pack('<II', int(base_ts + i), 0)  # Seconds + microseconds
        length = struct.pack('<I', len(raw))
        output.write(ts)
        output.write(length)
        output.write(raw)
    
    return output.getvalue()


if __name__ == '__main__':
    data = create_test_pcap_modbus()
    with open('sample_pcaps/test_modbus.pcap', 'wb') as f:
        f.write(data)
    print(f"Created test PCAP: {len(data)} bytes")