"""Modbus TCP client for reading registers and coils."""

import time
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any

try:
    from pymodbus.client import ModbusTcpClient
except ImportError:
    ModbusTcpClient = None  # type: ignore


@dataclass
class ModbusTransaction:
    """Single Modbus transaction record."""
    timestamp: float
    function_code: int
    address: int
    quantity: int
    values: List[int] = field(default_factory=list)
    unit_id: int = 1


class ModbusClient:
    """Thin wrapper around pymodbus with transaction logging."""

    def __init__(self, host: str = "localhost", port: int = 502, unit_id: int = 1):
        self.host = host
        self.port = port
        self.unit_id = unit_id
        self._client: Optional[Any] = None
        self.transactions: List[ModbusTransaction] = []
        self._connected = False

    def connect(self) -> bool:
        if ModbusTcpClient is None:
            raise RuntimeError("pymodbus not installed. pip install pymodbus")
        self._client = ModbusTcpClient(self.host, port=self.port)
        self._connected = self._client.connect()
        return self._connected

    def close(self) -> None:
        if self._client:
            self._client.close()
        self._connected = False

    def read_holding_registers(self, address: int, count: int) -> List[int]:
        if not self._connected:
            raise ConnectionError("Not connected to Modbus server")
        result = self._client.read_holding_registers(address, count, slave=self.unit_id)
        if result.isError():
            raise IOError(f"Modbus error: {result}")
        values = list(result.registers)
        self.transactions.append(ModbusTransaction(
            timestamp=time.time(),
            function_code=3,
            address=address,
            quantity=count,
            values=values,
            unit_id=self.unit_id,
        ))
        return values

    def write_single_register(self, address: int, value: int) -> bool:
        if not self._connected:
            raise ConnectionError("Not connected to Modbus server")
        result = self._client.write_register(address, value, slave=self.unit_id)
        if result.isError():
            raise IOError(f"Modbus error: {result}")
        self.transactions.append(ModbusTransaction(
            timestamp=time.time(),
            function_code=6,
            address=address,
            quantity=1,
            values=[value],
            unit_id=self.unit_id,
        ))
        return True

    def write_multiple_registers(self, address: int, values: List[int]) -> bool:
        if not self._connected:
            raise ConnectionError("Not connected to Modbus server")
        result = self._client.write_registers(address, values, slave=self.unit_id)
        if result.isError():
            raise IOError(f"Modbus error: {result}")
        self.transactions.append(ModbusTransaction(
            timestamp=time.time(),
            function_code=16,
            address=address,
            quantity=len(values),
            values=values,
            unit_id=self.unit_id,
        ))
        return True

    def read_coils(self, address: int, count: int) -> List[int]:
        if not self._connected:
            raise ConnectionError("Not connected to Modbus server")
        result = self._client.read_coils(address, count, slave=self.unit_id)
        if result.isError():
            raise IOError(f"Modbus error: {result}")
        values = [1 if b else 0 for b in result.bits]
        self.transactions.append(ModbusTransaction(
            timestamp=time.time(),
            function_code=1,
            address=address,
            quantity=count,
            values=values,
            unit_id=self.unit_id,
        ))
        return values

    def write_single_coil(self, address: int, value: bool) -> bool:
        if not self._connected:
            raise ConnectionError("Not connected to Modbus server")
        result = self._client.write_coil(address, value, slave=self.unit_id)
        if result.isError():
            raise IOError(f"Modbus error: {result}")
        self.transactions.append(ModbusTransaction(
            timestamp=time.time(),
            function_code=5,
            address=address,
            quantity=1,
            values=[1 if value else 0],
            unit_id=self.unit_id,
        ))
        return True

    def get_recent_transactions(self, seconds: int = 300) -> List[ModbusTransaction]:
        cutoff = time.time() - seconds
        return [t for t in self.transactions if t.timestamp >= cutoff]
