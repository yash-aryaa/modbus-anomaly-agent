#!/usr/bin/env python3
"""Anomaly detector using statistical analysis and MITRE ICS rules."""

import time
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from collections import defaultdict
from enum import Enum

try:
    from src.modbus.client import ModbusClient
    from src.modbus.transaction import ModbusTransaction
    from src.agent.models import DetectionResult, Alert, AnomalyScore
except ImportError:
    try:
        from modbus.client import ModbusClient
        from modbus.transaction import ModbusTransaction
        from agent.models import DetectionResult, Alert, AnomalyScore
    except ImportError:
        ModbusClient = None
        ModbusTransaction = None
        DetectionResult = None
        Alert = None
        AnomalyScore = None


class MITREICSTechnique(Enum):
    """MITRE ATT&CK for ICS techniques."""
    T0831 = "Manipulation of Control"
    T0856 = "Parameter Modification"
    T0817 = "Program Upload/Download"
    T0804 = "Loss of View"
    T0801 = "Denial of Control"


@dataclass
class AnomalyScoreLocal:
    """Score for a single anomaly."""
    technique: str
    confidence: float
    evidence: str
    details: Dict[str, Any]


@dataclass
class AlertLocal:
    """Alert for operator notification."""
    technique: str
    confidence: float
    evidence: str
    mitre_name: str = ""
    source_ip: str = ""
    timestamp: float = 0.0


@dataclass
class DetectionResultLocal:
    anomalies: List[AnomalyScoreLocal] = field(default_factory=list)
    alerts: List[AlertLocal] = field(default_factory=list)
    traffic_count: int = 0
    anomaly_count: int = 0
    summary: str = ""


class AnomalyDetector:
    """Detects anomalous Modbus traffic patterns."""
    
    SAFETY_COILS = [40001, 40002, 40003, 40010, 40020]  # Example addresses

    NORMAL_HOURS = (6, 22)  # 6 AM to 10 PM

    def __init__(self, baseline_seconds: int = 300):
        self.baseline_seconds = baseline_seconds
        self.register_stats: Dict[int, Dict[str, float]] = defaultdict(
            lambda: {"mean": 0, "std": 1, "count": 0}
        )
        self.coil_stats: Dict[int, Dict[str, int]] = defaultdict(
            lambda: {"on_count": 0, "off_count": 0, "total": 0}
        )
        self._train_samples = 0

    def train_baseline(self, transactions: List) -> None:
        for tx in transactions:
            if hasattr(tx, 'function_code'):
                fc = tx.function_code
                addr = tx.address
                values = getattr(tx, 'values', [])
            else:
                fc = tx.get('function_code', 0)
                addr = tx.get('address', 0)
                values = tx.get('values', [])

            if fc in (1, 5):
                for val in (values if isinstance(values, list) else []):
                    if val == 1:
                        self.coil_stats[addr]["on_count"] += 1
                    else:
                        self.coil_stats[addr]["off_count"] += 1
                    self.coil_stats[addr]["total"] += 1
            else:
                for val in values if isinstance(values, list) else []:
                    mean = self.register_stats[addr]["mean"]
                    count = self.register_stats[addr]["count"]
                    self.register_stats[addr]["mean"] = (mean * count + val) / (count + 1)
                    self.register_stats[addr]["count"] = count + 1
        self._train_samples += len(transactions)

    def detect(self, transactions: List, current_hour: Optional[int] = None) -> List[AnomalyScoreLocal]:
        anomalies = []
        if current_hour is None:
            current_hour = time.localtime().tm_hour
        outside_hours = not (self.NORMAL_HOURS[0] <= current_hour <= self.NORMAL_HOURS[1])

        for tx in transactions:
            if hasattr(tx, 'function_code'):
                fc = tx.function_code
                addr = tx.address
                values = getattr(tx, 'values', [])
            else:
                fc = tx.get('function_code', 0)
                addr = tx.get('address', 0)
                values = tx.get('values', [])

            if fc in (5, 15, 16) and addr in self.SAFETY_COILS:
                confidence = 0.9 if outside_hours else 0.6
                anomalies.append(AnomalyScoreLocal(
                    technique="T0831",
                    confidence=confidence,
                    evidence=f"Write to safety coil {addr}",
                    details={"value": values[0] if values else None, "hour": current_hour}
                ))

            if addr in self.register_stats and self.register_stats[addr]["count"] > 10:
                mean = self.register_stats[addr]["mean"]
                std = max(1, self.register_stats[addr]["std"])
                for val in values:
                    z_score = abs(val - mean) / std
                    if z_score > 3:
                        anomalies.append(AnomalyScoreLocal(
                            technique="T0856",
                            confidence=min(0.95, z_score / 5),
                            evidence=f"Register {addr} value {val} deviates {z_score:.1f}σ from mean",
                            details={"value": val, "mean": mean, "z_score": z_score}
                        ))
        return anomalies

    def explain_technique(self, technique: str) -> str:
        explanations = {
            "T0831": "Modification of Control - Unauthorized changes to process control signals that can stop equipment, change setpoints, or bypass safety interlocks.",
            "T0856": "Parameter Modification - Altering operational parameters like thresholds, timing, or configuration values.",
            "T0817": "Program Upload/Download - Transferring programs to/from PLC memory, potentially introducing malicious code.",
            "T0804": "Loss of View - Communication disruption that hides attacker activity from operators.",
            "T0801": "Denial of Control - Flooding or blocking communication to prevent legitimate control commands."
        }
        return explanations.get(technique, f"Unknown technique: {technique}")

    def analyze_traffic(self, transactions: List) -> DetectionResultLocal:
        anomalies = self.detect(transactions)
        technique_scores = defaultdict(list)
        for a in anomalies:
            technique_scores[a.technique].append(a)

        alerts = []
        for technique, scores in technique_scores.items():
            avg_conf = sum(s.confidence for s in scores) / len(scores)
            evidence_list = [s.evidence for s in scores]
            alerts.append(AlertLocal(
                technique=technique,
                confidence=avg_conf,
                evidence="; ".join(evidence_list[:3]),
                mitre_name={
                    "T0831": "Manipulation of Control",
                    "T0856": "Parameter Modification",
                    "T0817": "Program Upload/Download",
                    "T0804": "Loss of View",
                    "T0801": "Denial of Control"
                }.get(technique, technique)
            ))

        result = DetectionResultLocal(
            anomalies=anomalies,
            alerts=alerts,
            traffic_count=len(transactions),
            anomaly_count=len(anomalies)
        )
        
        if anomalies:
            result.summary = f"Detected {len(anomalies)} anomaly type(s) in {len(transactions)} transactions"
        else:
            result.summary = f"No anomalies detected in {len(transactions)} transactions"
        return result