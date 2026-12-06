#!/usr/bin/env python3
"""
OT Protocol Security Agent - Project Brief (AGENTS.md)

Save an identical copy of this file in the repo root as `AGENTS.md`. Follow it in every task.

## 1. Roles

- **Me:** an OT/ICS cybersecurity engineer. I set the scope, audit everything you build, and approve each milestone gate.
- **You:** the lead engineer. You write the code, tests and docs, and you report honestly.
- I must be able to explain every part of this project **without AI**. Prefer simple, readable, well-commented code over clever code. Explain non-obvious decisions in plain language.

## 2. What we are building

`modbus-anomaly-agent` is a local-first, passive industrial protocol analysis tool. It reads network captures (PCAP), parses Modbus TCP deterministically, detects suspicious behaviour with rules and an approved baseline, and uses a locally hosted LLM only to explain findings. A human analyst reviews every finding. Output is a JSON and HTML report where every finding links to packet-level evidence.

First version scope: **Modbus TCP only.** Make it excellent before anything else.

## 3. Why it is different (design intent)

OT environments need availability, strict segmentation, data sovereignty, passive monitoring and deterministic controls. So:

- Deterministic detection first. AI reasoning second. Human validation always.
- No cloud APIs, no telemetry, no network dependency at runtime.
- The tool never touches the process: no packets sent, no PLC writes, no firewall changes, no remediation.
- SPAN/TAP capture can lose packets. Measure and report capture quality; never promise perfect visibility.

## 4. Non-negotiable rules

1. The LLM only explains. It never decides whether traffic is malicious, and it is never part of detection or scoring.
2. Passive only: read PCAP files. Never send packets, never write to PLCs, no remediation.
3. No outbound network calls at runtime, no telemetry. The only network call allowed is the local LLM on localhost.
4. Every finding cites evidence: pcap file and hash, packet number, timestamp, src/dst, unit ID, function code, rule ID.
5. A Modbus write (0x05, 0x06, 0x10) is not automatically malicious. Context needed: asset role, expected peers, approved baseline.
6. MITRE ATT&CK for ICS mapping only when the evidence supports it. Never invent technique IDs; use only IDs I give you and leave a TODO for the rest.
7. Never invent protocol facts, test results, benchmark numbers or claims. If unsure, write TODO and tell me. Unmeasured means "not measured".
8. Use only synthetic or public data. No real plant, employer or client data, names or IPs, ever.
9. The baseline is approved by a human. Detect mode never changes it.
10. If a requirement is ambiguous, stop and ask.

## 5. Architecture

```mermaid
flowchart TD
    A["PCAP file (later: SPAN/TAP)"] --> B["PCAP loader + capture validator"]
    B --> C["Modbus TCP parser (own MBAP/PDU logic)"]
    C --> D["Rule engine + approved baseline"]
    D --> E["Structured security events"]
    E --> F["MITRE ICS mapper (evidence-conditioned)"]
    E --> G["Local LLM via Ollama (explain only)"]
    F --> H["Evidence correlation"]
    G --> H
    H --> I["Pydantic-validated findings"]
    I --> J["Human analyst review"]
    J --> K["JSON / HTML report"]
```

Repo layout:

```text
modbus-anomaly-agent/
  README.md  AGENTS.md  Dockerfile  docker-compose.yml  requirements.txt
  config/        detection_rules.yaml  asset_inventory.yaml  model_config.yaml
  capture/       pcap_loader.py  capture_validator.py
  protocols/     modbus/ (parser.py, function_codes.py)   dnp3/ iec104/ (Planned, empty)
  detection/     rule_engine.py  baseline.py  anomaly_detector.py
  intelligence/  local_llm.py  mitre_mapper.py  analyst_agent.py  risk_engine.py
  schemas/       events.py  findings.py
  api/           FastAPI backend
  dashboard/     app.py (Streamlit)
  sample_pcaps/  tools/  benchmarks/  tests/
  docs/          architecture.md  safety.md  benchmarks.md  gates/
```

`detection/` must never import from `intelligence/` or any LLM library.

## 6. Tech stack and environment

Python 3.11, type hints, pydantic v2, pytest + hypothesis, ruff, mypy. Scapy or dpkt only for reading PCAPs; parse Modbus with our own `struct` logic. Ollama for local inference (small Qwen 2.5 3B/7B instruct class model; the code must be model-independent and work with the LLM absent). FastAPI + Streamlit, Docker Compose.

Dev machine (assumed, tell me if this is wrong): Windows 11, 16 GB RAM. Keep the code cross-platform (paths, line endings). Do not make a large model a hard requirement.

## 7. Out of scope for now

DNP3, IEC 60870-5-104 and IEC 61850 GOOSE (mark as **Planned** only). Active probing. Remediation or firewall changes. Cloud AI APIs. Dashboard work before M5.

## 8. How we work: milestone gates

The plan lives in `OT_Protocol_Agent_Plan.xlsx`: sheets **Gates** (M0-M7), **To-Do** (20 steps), **Hermes Prompts** (the prompts to execute, by ID). Treat it as the source of truth for scope and order.

| Gate | What | Steps | Prompts |
|---|---|---|---|
| M0 | Audit existing repo, skeleton, safety docs, architecture diagram | 1-2 | P00-P03 |
| M1 | Modbus TCP parser: schemas, test PCAPs, loader, parser, tests | 3-7 | P04-P10 |
| M2 | Baseline, six detection rules, CLI and reports, v0.1.0 | 8-10 | P11-P15 |
| M3 | Local AI layer with evidence guard | 11-12 | P16-P17 |
| M4 | MITRE ICS mapping and risk engine | 13-14 | P18-P19 |
| M5 | Benchmarks and analyst dashboard | 15-16 | P20-P22 |
| M6 | Docker and air-gapped deployment proof | 17 | P23-P24 |
| M7 | Hardening, docs, v1.0.0 | 18-20 | P25-P27 |

Gate rules:

1. Work on **one gate at a time**, in order. Do no pre-work for the next gate.
2. Per task: plan briefly, implement, run tests, then report using section 9.
3. When a gate's tasks are done, write `docs/gates/M<n>_gate_report.md` (section 10) and **STOP**.
4. I run the self-check questions myself and verify the definition of done.
5. You start the next gate only when I send exactly `APPROVED M<n>`. If I send `CHANGES M<n>: ...`, fix, update the report and stop again.
6. You never approve your own gate. You never push, publish or post anything without my instruction.
7. Hard stops inside gates: after the audit note in M0 (wait for my evolve-or-restart decision); after P06 in M1 (I download public PCAPs); before the MITRE mapper in M4 (I supply verified technique IDs); before any network-blocking or firewall command in M6 (show me first); ask me for the licence in M7.

## 9. Report after every task

- Files changed (paths).
- Exact commands to run the tests and demo, with real, unedited output.
- What is done, what is partial, what is NOT done.
- Assumptions you made and risks you see.
- Questions for me.

## 10. Gate report template (`docs/gates/M<n>_gate_report.md`)

1. Gate, date, summary in 5 lines.
2. How it works in plain language (so I can explain it without AI).
3. Where to look: key files and functions.
4. How to run it, with real output.
5. Definition-of-done checklist with evidence for each item.
6. Not done, known limitations, open risks.
7. Five questions I should be able to answer (no answers included).
8. Status line: `AWAITING APPROVAL`.

## 11. Commit and quality habits

One task per branch, small commits, conventional commit messages. Keep CI green. Never commit PCAPs outside `sample_pcaps/`. Never claim in docs what a test or benchmark does not back; mark it Planned.

## 12. First instruction

Read this brief and the workbook, reply with the summary requested in prompt P00, and write no code until I send `START M0`.