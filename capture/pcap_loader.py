#!/usr/bin/env python3
"""
PCAP Loader and Capture Validator

Reads PCAP files, validates capture quality, reports packet loss.
Uses dpkt for PCAP parsing (cross-platform, no libpcap dependency).
"""

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import dpkt


@dataclass
class PacketInfo:
    """Information about a captured packet."""
    index: int
    timestamp: float
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    raw_bytes: bytes
    packet_hash: str = field(init=False)
    
    def __post_init__(self):
        # Calculate hash for evidence citation
        self.packet_hash = hashlib.sha256(self.raw_bytes).hexdigest()[:16]


@dataclass
class CaptureStats:
    """Statistics about the PCAP capture."""
    total_packets: int
    ip_packets: int
    tcp_packets: int
    udp_packets: int
    other_packets: int
    file_size_bytes: int
    file_hash: str
    packet_loss_estimate: Optional[float] = None
    duration_seconds: float = 0.0


@dataclass
class PCAPFile:
    """Represents a loaded PCAP file with metadata."""
    path: Path
    file_hash: str = ""  # SHA256 hash of file
    packets: List[PacketInfo] = field(default_factory=list)
    stats: Optional[CaptureStats] = None
    error: Optional[str] = None
    
    @property
    def is_valid(self) -> bool:
        return self.error is None and self.stats is not None


def calculate_file_hash(filepath: Path) -> str:
    """Calculate SHA256 hash of a file."""
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            sha256.update(chunk)
    return sha256.hexdigest()


def load_pcap(filepath: str) -> PCAPFile:
    """
    Load a PCAP file and extract packet information.
    
    Args:
        filepath: Path to the PCAP file
        
    Returns:
        PCAPFile object with packets and statistics
    """
    path = Path(filepath)
    
    if not path.exists():
        return PCAPFile(path=path, error=f"File not found: {filepath}")
    
    pcap_file = PCAPFile(
        path=path,
        file_hash=calculate_file_hash(path)
    )
    
    try:
        with open(path, 'rb') as f:
            pcap = dpkt.pcap.Reader(f)
            
            raw_packets = []
            for timestamp, buf in pcap:
                raw_packets.append((timestamp, buf))
            
            # Calculate file size
            pcap_file.stats = CaptureStats(
                total_packets=len(raw_packets),
                ip_packets=0,
                tcp_packets=0,
                udp_packets=0,
                other_packets=0,
                file_size_bytes=path.stat().st_size,
                file_hash=pcap_file.file_hash
            )
            
            # Process each packet
            first_ts = None
            last_ts = None
            
            for idx, (timestamp, buf) in enumerate(raw_packets):
                try:
                    # Parse Ethernet frame
                    eth = dpkt.ethernet.Ethernet(buf)
                    
                    if isinstance(eth.data, dpkt.ip.IP):
                        ip = eth.data
                        pcap_file.stats.ip_packets += 1
                        
                        # Track duration
                        if first_ts is None:
                            first_ts = timestamp
                        last_ts = timestamp
                        
                        src_ip = '.'.join(map(str, ip.src))
                        dst_ip = '.'.join(map(str, ip.dst))
                        
                        if isinstance(ip.data, dpkt.tcp.TCP):
                            pcap_file.stats.tcp_packets += 1
                            tcp = ip.data
                            src_port = tcp.sport
                            dst_port = tcp.dport
                        elif isinstance(ip.data, dpkt.udp.UDP):
                            pcap_file.stats.udp_packets += 1
                            udp = ip.data
                            src_port = udp.sport
                            dst_port = udp.dport
                        else:
                            pcap_file.stats.other_packets += 1
                            continue
                        
                        packet = PacketInfo(
                            index=idx,
                            timestamp=timestamp,
                            source_ip=src_ip,
                            dest_ip=dst_ip,
                            source_port=src_port,
                            dest_port=dst_port,
                            raw_bytes=buf
                        )
                        pcap_file.packets.append(packet)
                        
                except Exception:
                    pcap_file.stats.other_packets += 1
                    continue
            
            if first_ts and last_ts:
                pcap_file.stats.duration_seconds = last_ts - first_ts
            
    except Exception as e:
        pcap_file.error = str(e)
    
    return pcap_file


def get_modbus_packets(pcap: PCAPFile) -> List[PacketInfo]:
    """Filter packets to only those on Modbus TCP port (502)."""
    return [
        p for p in pcap.packets
        if p.source_port == 502 or p.dest_port == 502
    ]


def validate_capture_quality(pcap: PCAPFile) -> dict:
    """
    Analyze capture quality and return metrics.
    
    Returns dict with:
    - packet_loss_pct: Estimated packet loss
    - tcp_handshake_completeness: Ratio of SYN/SYN-ACK/ACK trios
    - modbus_traffic_ratio: Percentage of packets using Modbus
    - capture_gaps: List of time gaps indicating potential drops
    """
    if not pcap.stats or pcap.error:
        return {"error": pcap.error}
    
    modbus_packets = get_modbus_packets(pcap)
    modbus_ratio = len(modbus_packets) / max(pcap.stats.total_packets, 1)
    
    # Simple gap detection (packets arriving >1s apart)
    gaps = []
    for i in range(1, len(pcap.packets)):
        gap = pcap.packets[i].timestamp - pcap.packets[i-1].timestamp
        if gap > 1.0:
            gaps.append({"start_idx": i-1, "end_idx": i, "gap_seconds": gap})
    
    return {
        "packet_loss_pct": pcap.stats.packet_loss_estimate or 0.0,
        "modbus_traffic_ratio": modbus_ratio,
        "tcp_handshake_completeness": 0.0,  # TODO: implement
        "capture_gaps": gaps[:10],  # Limit for readability
        "total_modbus_packets": len(modbus_packets)
    }