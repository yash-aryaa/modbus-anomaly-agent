#!/usr/bin/env python3
"""
Modbus TCP Parser

Parses Modbus TCP packets into structured ModbusRequest/Response objects.
Uses dpkt for reliable packet parsing - cross-platform, deterministic.
"""

import struct
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import List, Optional, Tuple, Union

import dpkt

from capture.pcap_loader import PacketInfo, get_modbus_packets, PCAPFile
from schemas.modbus_types import (
    FunctionCode,
    ModbusExceptionCode,
    MBAPHeader,
    ModbusRequest,
    ModbusResponse,
)


class ParseError(Exception):
    """Raised when packet cannot be parsed as Modbus TCP."""
    pass


@dataclass
class ParsedModbusPacket:
    """A fully parsed Modbus TCP packet."""
    transaction_id: int
    unit_id: int
    function_code: int
    data: bytes
    packet_index: int  # Index in original PCAP
    packet_hash: str
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int

    @property
    def is_request(self) -> bool:
        """True if this is a request (client -> server on port 502)."""
        return self.source_port != 502 and self.dest_port == 502

    @property
    def is_response(self) -> bool:
        """True if this is a response (server on port 502 -> client)."""
        return self.source_port == 502 and self.dest_port != 502


def parse_mbap_header(data: bytes) -> Tuple[MBAPHeader, bytes]:
    """
    Parse the 6-byte MBAP header.
    
    MBAP Header Structure (6 bytes):
    - Transaction Identifier (2 bytes): Big-endian unsigned short
    - Protocol Identifier (2 bytes): Often 0 for Modbus TCP
    - Length (2 bytes): Count of following bytes (Unit ID + PDU)
    
    Returns:
        Tuple of (MBAPHeader, remaining_bytes)
    """
    if len(data) < 6:
        raise ParseError(f"MBAP header too short: {len(data)} bytes")
    
    transaction_id, protocol_id, length = struct.unpack('>HHH', data[:6])
    
    # The rest should be: Unit ID (1 byte) + PDU
    remaining = data[6:]
    
    expected_len = length
    actual_len = len(remaining)
    
    if actual_len < expected_len:
        # Truncated packet
        remaining = remaining + b'\x00' * (expected_len - actual_len)
    
    return MBAPHeader(
        transaction_id=transaction_id,
        protocol_id=protocol_id,
        length=length
    ), remaining


def parse_pdu(data: bytes) -> Tuple[int, bytes]:
    """
    Parse the PDU (Protocol Data Unit).
    
    PDU Structure:
    - Function Code (1 byte)
    - Data (variable)
    
    Returns:
        Tuple of (function_code, data_bytes)
    """
    if len(data) < 1:
        raise ParseError("PDU empty")
    
    function_code = data[0]
    pdu_data = data[1:]
    
    return function_code, pdu_data


def parse_modbus_packet(packet: PacketInfo, 
                        raw_data: bytes = None) -> Optional[ParsedModbusPacket]:
    """
    Parse a single packet as Modbus TCP.
    
    Uses dpkt to properly parse Ethernet/IP/TCP headers.
    
    Args:
        packet: PacketInfo from PCAP
        raw_data: Raw packet bytes (if None, use packet.raw_bytes)
        
    Returns:
        ParsedModbusPacket or None if not Modbus TCP
    """
    # Check if it's Modbus TCP (port 502)
    if packet.source_port != 502 and packet.dest_port != 502:
        return None
    
    try:
        # Get raw packet bytes
        if raw_data is None:
            raw_data = packet.raw_bytes
        
        # Parse Ethernet frame using dpkt
        eth = dpkt.ethernet.Ethernet(raw_data)
        
        # Must be IP
        if not isinstance(eth.data, dpkt.ip.IP):
            return None
        
        ip = eth.data
        
        # Must be TCP
        if not isinstance(ip.data, dpkt.tcp.TCP):
            return None
        
        tcp = ip.data
        
        # TCP payload should contain Modbus TCP (MBAP + PDU)
        if len(tcp.data) < 7:  # MBAP(6) + UnitID(1) + FC(1) minimum
            return None
        
        # Parse MBAP header (first 6 bytes of TCP payload)
        modbus_data = tcp.data
        transaction_id, protocol_id, length = struct.unpack('>HHH', modbus_data[:6])
        
        # Validate protocol ID (should be 0 for Modbus TCP)
        if protocol_id != 0:
            return None
        
        # Extract Unit ID and PDU
        unit_id = modbus_data[6]
        pdu_data = modbus_data[7:]
        
        if len(pdu_data) < 1:
            return None
        
        function_code = pdu_data[0]
        pdu_payload = pdu_data[1:]
        
        # Build source/dest IP strings
        src_ip = '.'.join(str(b) for b in ip.src)
        dst_ip = '.'.join(str(b) for b in ip.dst)
        
        return ParsedModbusPacket(
            transaction_id=transaction_id,
            unit_id=unit_id,
            function_code=function_code,
            data=pdu_payload,
            packet_index=packet.index,
            packet_hash=packet.packet_hash,
            source_ip=src_ip,
            dest_ip=dst_ip,
            source_port=tcp.sport,
            dest_port=tcp.dport
        )
        
    except Exception:
        return None


def parse_pcap_file(pcap_path: Union[str, Path]) -> List[ParsedModbusPacket]:
    """
    Parse all Modbus TCP packets from a PCAP file.
    
    Args:
        pcap_path: Path to PCAP file
        
    Returns:
        List of ParsedModbusPacket objects
    """
    from capture.pcap_loader import load_pcap, PCAPFile
    
    pcap = load_pcap(str(pcap_path))
    if pcap.error:
        raise ParseError(pcap.error)
    
    modbus_packets = get_modbus_packets(pcap)
    parsed_packets = []
    
    for packet in modbus_packets:
        parsed = parse_modbus_packet(packet)
        if parsed:
            parsed_packets.append(parsed)
    
    return parsed_packets


def is_response(packet: ParsedModbusPacket, 
                request_tx_id: Optional[int] = None) -> bool:
    """Determine if packet is a response (destination port 502 from client)."""
    return packet.is_response


def get_function_name(fc: int) -> str:
    """Get human-readable function code name."""
    try:
        return FunctionCode(fc).name
    except ValueError:
        return f"FC{fc:02d}"


# Export key types
__all__ = [
    'ParseError',
    'ParsedModbusPacket',
    'parse_modbus_packet',
    'parse_pcap_file',
    'is_response',
    'get_function_name',
]