#!/usr/bin/env python3
"""
Safety Documentation

## Passive Analysis Only

This tool performs READ-ONLY analysis of network captures. It:
- Reads PCAP files from disk
- Parses Modbus TCP protocol structures
- Detects anomalies based on rules
- Generates reports

It NEVER:
- Sends packets to the network
- Writes to PLCs or RTUs
- Modifies firewall rules
- Performs active scanning
- Makes outbound network calls

## Data Handling

- Only uses synthetic or publicly licensed PCAP files
- No real plant data, IP addresses, or proprietary information
- All findings are evidence-based with packet citations

## LLM Usage

The local LLM (via Ollama) is used ONLY for explanation:
- Receives structured events only, never raw packet data
- Does NOT make detection decisions
- Cannot be called in offline mode