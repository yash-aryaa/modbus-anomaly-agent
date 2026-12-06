from dataclasses import dataclass, field
from typing import List


@dataclass
class ModbusTransaction:
    """Single Modbus transaction record."""
    timestamp: float
    function_code: int
    address: int
    quantity: int
    values: List[int] = field(default_factory=list)
    unit_id: int = 1
