#!/usr/bin/env python3
"""
Architecture Overview

## Data Flow

1. **CAP** (PCAP file) → captured packets stored locally
2. **LOADER** → reads PCAP, validates capture quality, reports packet loss
3. **PARSER** → decodes Modbus TCP MBAP + PDU into structured events
4. **RULE ENGINE** → applies deterministic rules + approved baseline
5. **EVENTS** → produces structured security events
6. **MITRE MAPPER** → evidence-conditioned technique mapping
7. **LLM** → generates plain-language explanations (never decisions)
8. **FINDINGS** → Pydantic-validated output
9. **REPORT** → human review, JSON/HTML output

## Key Components

### capture/
- `pcap_loader.py`: Uses dpkt to read PCAP files, detects packet loss
- `capture_validator.py`: Reports capture quality metrics

### protocols/modbus/
- `parser.py`: Modbus TCP MBAP header, PDU parsing
- `function_codes.py`: Enumerations for FC 1-128
- `schemas.py`: Pydantic models for ModbusRegister, ModbusCoil, etc.

### detection/
- `rule_engine.py`: Rule definitions and application
- `baseline.py`: Approved normal behavior patterns
- `anomaly_detector.py`: Orchestrates detection

### intelligence/
- `local_llm.py`: Evidence guard wrapper for Ollama
- `mitre_mapper.py`: Technique ID mapping logic
- `analyst_agent.py`: Human-in-the-loop coordination
- `risk_engine.py`: Scoring based on MITRE + context

### schemas/
- `events.py`: Internal event structures
- `findings.py`: Final validated findings

## Non-Goals (M0-M7)
- DNP3, IEC 104, IEC 61850 GOOSE (Planned, not implemented)
- Active network probing
- Cloud telemetry or APIs
- Automated remediation