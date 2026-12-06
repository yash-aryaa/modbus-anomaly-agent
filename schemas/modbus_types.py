#!/usr/bin/env python3
"""
Modbus TCP Protocol Schemas

Defines the structure and validation for Modbus TCP messages.
Uses Pydantic v2 for data validation.
"""

from dataclasses import dataclass
from enum import IntEnum
from typing import Optional, Union
from pydantic import BaseModel, Field


# Modbus Function Codes
class FunctionCode(IntEnum):
    """Modbus function codes 1-128."""
    READ_COILS = 1
    READ_DISCRETE_INPUTS = 2
    READ_HOLDING_REGISTERS = 3
    READ_INPUT_REGISTERS = 4
    WRITE_SINGLE_COIL = 5
    WRITE_SINGLE_REGISTER = 6
    WRITE_MULTIPLE_COILS = 15
    WRITE_MULTIPLE_REGISTERS = 16
    READ_FILE_RECORD = 20
    WRITE_FILE_RECORD = 21
    READ_EXCEPTION_STATUS = 7
    DIAGNOSTIC = 17
    GET_COMMA_INTEGRITY_COUNTER = 119


class ModbusExceptionCode(IntEnum):
    """Modbus exception codes."""
    ILLEGAL_FUNCTION = 1
    ILLEGAL_DATA_ADDRESS = 2
    ILLEGAL_DATA_VALUE = 3
    SLAVE_DEVICE_FAILURE = 4
    ILLEGAL_ID = 5
    SLAVE_DEVICE_BUSY = 6
    MEMORY_PARITY_ERROR = 8
    GATEWAY_PATH_UNAVAILABLE = 9
    GATEWAY_TARGET_DEVICE_FAILED = 10


class MBAPHeader(BaseModel):
    """MBAP (Modbus Application Protocol) Header for TCP.
    
    The MBAP header is 6 bytes:
    - Transaction Identifier (2 bytes): Set by client, echoed by server
    - Protocol Identifier (2 bytes): Always 0 for Modbus TCP
    - Length (2 bytes): Length of remaining message (unit ID + PDU)
    """
    transaction_id: int = Field(ge=0, le=65535)
    protocol_id: int = Field(default=0, ge=0, le=65535)  # Always 0 for Modbus TCP
    length: int = Field(ge=1, le=255)  # Unit ID + PDU


class ModbusPDU(BaseModel):
    """Base Modbus PDU (Protocol Data Unit)."""
    function_code: FunctionCode
    
    def to_bytes(self) -> bytes:
        """Serialize PDU to bytes."""
        raise NotImplementedError


class ExceptionResponse(BaseModel):
    """Modbus Exception Response."""
    function_code: FunctionCode  # Original FC + 0x80
    exception_code: ModbusExceptionCode


@dataclass
class ModbusRequest:
    """Modbus request structure."""
    transaction_id: int
    unit_id: int  # 1-247
    function_code: FunctionCode
    data: bytes
    
    def __post_init__(self):
        assert 0 <= self.unit_id <= 247, f"Invalid unit ID: {self.unit_id}"
        assert self.transaction_id >= 0, f"Invalid transaction ID: {self.transaction_id}"


@dataclass
class ModbusResponse:
    """Modbus response structure."""
    transaction_id: int
    unit_id: int
    function_code: FunctionCode
    data: bytes
    success: bool = True
    exception_code: Optional[ModbusExceptionCode] = None


@dataclass
class ReadCoilsRequest:
    """Function Code 1: Read Coils"""
    transaction_id: int
    unit_id: int
    starting_address: int  # 0-65535
    quantity: int  # 1-2000
    
    def __post_init__(self):
        assert 0 <= self.starting_address <= 65535
        assert 1 <= self.quantity <= 2000


@dataclass
class ReadHoldingRegistersRequest:
    """Function Code 3: Read Holding Registers"""
    transaction_id: int
    unit_id: int
    starting_address: int  # 0-65535
    quantity: int  # 1-125
    
    def __post_init__(self):
        assert 0 <= self.starting_address <= 65535
        assert 1 <= self.quantity <= 125


@dataclass
class WriteSingleCoilRequest:
    """Function Code 5: Write Single Coil"""
    transaction_id: int
    unit_id: int
    output_address: int  # 0-65535
    value: int  # 0x0000 or 0xFF00
    
    def __post_init__(self):
        assert 0 <= self.output_address <= 65535
        assert self.value in (0x0000, 0xFF00)


@dataclass
class WriteMultipleRegistersRequest:
    """Function Code 16: Write Multiple Registers"""
    transaction_id: int
    unit_id: int
    starting_address: int
    register_count: int
    data: bytes  # 2 * register_count bytes
    
    def __post_init__(self):
        assert 0 <= self.starting_address <= 65535
        assert len(self.data) % 2 == 0, "Register data must be even length"