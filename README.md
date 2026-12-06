# Modbus Anomaly Agent

Local-first, passive Modbus TCP security analysis tool.

## Architecture

```
PCAP → Loader → Parser → Rule Engine → Events → LLM → Findings → Report
```

## Key Files

- `capture/pcap_loader.py` - PCAP file handling with packet loss reporting
- `protocols/modbus/parser.py` - Deterministic Modbus TCP MBAP/PDU parsing
- `detection/rule_engine.py` - Configurable detection rules
- `schemas/findings.py` - Pydantic validation for findings

## Usage

```bash
python -m src.cli demo pcap-file.pcap
```

## License

MIT