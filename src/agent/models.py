"""Data classes for the Modbus Anomaly Agent."""

from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from enum import Enum


@dataclass
class AnomalyScore:
    """Score for a single anomaly."""
    technique: str
    confidence: float
    evidence: str
    details: Dict[str, Any]


@dataclass
class Alert:
    """Formatted alert for operator notification."""
    technique: str
    confidence: float
    evidence: str
    mitre_name: str = ""
    source_ip: str = ""
    timestamp: float = 0.0


@dataclass
class DetectionResult:
    """Full detection result for UI/ML integration."""
    anomalies: List[AnomalyScore] = field(default_factory=list)
    alerts: List[Alert] = field(default_factory=list)
    traffic_count: int = 0
    anomaly_count: int = 0
    summary: str = ""
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "anomalies": [vars(a) for a in self.anomalies],
            "alerts": [vars(a) for a in self.alerts],
            "traffic_count": self.traffic_count,
            "anomaly_count": self.anomaly_count,
            "summary": self.summary,
        }


__all__ = ["AnomalyScore", "Alert", "DetectionResult"]