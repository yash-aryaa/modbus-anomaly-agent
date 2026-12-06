#!/usr/bin/env python3
"""
Unit tests for Modbus TCP parser.

Run with: pytest tests/test_parser.py -v
"""

import pytest
from pathlib import Path

from protocols.modbus.parser import (
    parse_pcap_file,
    parse_modbus_packet,
    is_response,
    get_function_name,
    ParseError,
)
from capture.pcap_loader import load_pcap, PCAPFile


class TestParsePCAPFile:
    """Tests for PCAP file parsing."""
    
    def test_parse_test_pcap(self):
        """Parse the test PCAP file and verify Modbus packets are extracted."""
        pcap_path = Path(__file__).parent.parent / 'sample_pcaps' / 'test_modbus.pcap'
        
        if not pcap_path.exists():
            pytest.skip("Test PCAP not found - run tools/pcap_generator.py first")
        
        packets = parse_pcap_file(pcap_path)
        
        # Should find 5 Modbus packets (3 requests, 2 responses)
        assert len(packets) == 5, f"Expected 5 packets, got {len(packets)}"
    
    def test_parse_nonexistent_file(self):
        """Verify error handling for missing file."""
        with pytest.raises(ParseError):
            parse_pcap_file('/nonexistent/file.pcap')


class TestModbusPacket:
    """Tests for individual Modbus packet parsing."""
    
    @pytest.fixture
    def sample_packets(self):
        """Load sample packets from test PCAP."""
        pcap_path = Path(__file__).parent.parent / 'sample_pcaps' / 'test_modbus.pcap'
        if not pcap_path.exists():
            pytest.skip("Test PCAP not found")
        return parse_pcap_file(pcap_path)
    
    def test_transaction_ids(self, sample_packets):
        """Verify transaction IDs are preserved."""
        tx_ids = {p.transaction_id for p in sample_packets}
        assert tx_ids == {1, 2, 3}, f"Unexpected transaction IDs: {tx_ids}"
    
    def test_unit_ids(self, sample_packets):
        """All test packets use unit ID 1."""
        unit_ids = {p.unit_id for p in sample_packets}
        assert unit_ids == {1}, f"Unexpected unit IDs: {unit_ids}"
    
    def test_function_codes(self, sample_packets):
        """Verify function codes are correctly parsed."""
        fcs = {p.function_code for p in sample_packets}
        # FC 1 (Read Coils) appears in request and response
        # FC 3 (Read Holding Registers) 
        # FC 5 (Write Single Coil)
        assert 1 in fcs, "Missing FC1 (Read Coils)"
        assert 3 in fcs, "Missing FC3 (Read Holding Registers)"
        assert 5 in fcs, "Missing FC5 (Write Single Coil)"
    
    def test_is_response(self, sample_packets):
        """Determine if packets are requests or responses."""
        for pkt in sample_packets:
            assert pkt.is_response == (not pkt.is_request)


class TestFunctionNames:
    """Tests for function code name resolution."""
    
    def test_known_functions(self):
        """Verify known function codes return correct names."""
        assert get_function_name(1) == 'READ_COILS'
        assert get_function_name(3) == 'READ_HOLDING_REGISTERS'
        assert get_function_name(5) == 'WRITE_SINGLE_COIL'
        assert get_function_name(16) == 'WRITE_MULTIPLE_REGISTERS'
    
    def test_unknown_function(self):
        """Unknown function codes should return FCxx format."""
        assert get_function_name(255) == 'FC255'
        assert 'FC' in get_function_name(99)


class TestMBAPHeader:
    """Tests for MBAP header parsing."""
    
    @pytest.fixture
    def sample_packets(self):
        pcap_path = Path(__file__).parent.parent / 'sample_pcaps' / 'test_modbus.pcap'
        if not pcap_path.exists():
            pytest.skip("Test PCAP not found")
        return parse_pcap_file(pcap_path)
    
    def test_transaction_id_preserved(self, sample_packets):
        """Transaction ID should match between request and response."""
        # Request with tx_id=1
        tx1_packets = [p for p in sample_packets if p.transaction_id == 1]
        assert len(tx1_packets) == 2  # Request + Response
        
        # Same transaction ID in request and response
        req = [p for p in tx1_packets if p.is_request][0]
        resp = [p for p in tx1_packets if not p.is_request][0]
        assert req.transaction_id == resp.transaction_id


if __name__ == '__main__':
    pytest.main([__file__, '-v'])