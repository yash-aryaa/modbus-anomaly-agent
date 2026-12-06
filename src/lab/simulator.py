"""Simulator for Modbus TCP PLC process (in-memory, no network binding by default)."""

import random
import time
import copy
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any


@dataclass
class ModbusState:
    tank_level: float = 50.0
    pump_status: bool = True
    valve_status: str = "closed"
    coil_states: Dict[int, bool] = field(default_factory=dict)
    register_values: Dict[int, int] = field(default_factory=dict)

    def copy(self):
        return copy.deepcopy(self)


class PLCSimulator:
    def __init__(self, process_type: str = "tank"):
        self.process_type = process_type
        self.state = ModbusState()
        self.history = []  # For lab analysis
        self._running = False
        self._last_update = 0
        
    def start(self) -> None:
        """Start the simulation loop."""
        self._running = True
        self._last_update = time.time()
    
    def stop(self) -> None:
        """Stop the simulation."""
        self._running = False
        
    def update(self) -> None:
        """Update process state based on time and rules."""
        if not self._running:
            return
            
        now = time.time()
        if now - self._last_update < 1.0:  # 1Hz update rate
            return
            
        self._last_update = now
        
        # Simulate realistic process dynamics
        if self.process_type == "tank":
            # Tank level changes slowly with pump
            if self.state.pump_status:
                # Fill at 0.5% per second
                self.state.tank_level = min(100.0, self.state.tank_level + 0.5 * (1.0 / 1.0))
            else:
                # Drain at 0.3% per second
                self.state.tank_level = max(0.0, self.state.tank_level - 0.3 * (1.0 / 1.0))
                
            # Pump cycles randomly
            if random.random() < 0.05:
                self.state.pump_status = not self.state.pump_status
                
        elif self.process_type == "valve":
            # Valve cycling pattern
            if random.random() < 0.1:
                self.state.valve_status = "open" if self.state.valve_status == "closed" else "closed"
                
        # Update coil states based on process
        if self.state.tank_level > 80:
            self.state.coil_states[1] = True   # Pump ON
            self.state.coil_states[2] = True   # Valve OPEN
        elif self.state.tank_level < 20:
            self.state.coil_states[1] = False
            self.state.coil_states[2] = False
            
        # Update registers (simulate process variables)
        self.state.register_values[1000] = int(self.state.tank_level * 10)  # scaled value
        self.state.register_values[2000] = 1 if self.state.pump_status else 0
        self.state.register_values[3000] = 1 if self.state.valve_status == "open" else 0
        
        self.history.append(self.state.copy())
        
    def get_state(self) -> Dict[str, Any]:
        """Return current process state."""
        return self.state.copy()
        
    def get_history(self) -> List[Dict[str, Any]]:
        """Return process history."""
        return [state.copy() for state in self.history]
        
    def get_state_snapshot(self) -> Dict[str, Any]:
        """Get current state snapshot for agent input."""
        return {
            "tank_level": self.state.tank_level,
            "pump_status": self.state.pump_status,
            "valve_status": self.state.valve_status,
            "coil_states": self.state.coil_states,
            "register_values": self.state.register_values,
            "timestamp": time.time(),
        }

    def run(self) -> None:
        """Run the simulation loop (blocking)."""
        self.start()
        print("Starting PLC simulator (Ctrl+C to stop)...")
        try:
            while self._running:
                self.update()
                time.sleep(0.1)
        except KeyboardInterrupt:
            self.stop()
            print("\nStopped.")


if __name__ == "__main__":
    sim = PLCSimulator("tank")
    sim.run()