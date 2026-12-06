#!/usr/bin/env python3
import argparse
from src.lab.simulator import PLCSimulator
from src.agent.detector import AnomalyDetector
from src.agent.explainer import AIExplainer


def run_demo(target: str, port: int):
    """Run a demo with simulated attack and detection."""
    sim = PLCSimulator("tank")
    detector = AnomalyDetector()

    print(f"🚀 Starting Modbus Anomaly Agent demo against {target}:{port}")

    # Learn normal baseline first
    for _ in range(10):
        sim.update()
    print("✅ Baseline learned.")

    # Inject simulated attack
    print("⚠️  Injecting MITRE T0831 attack (Manipulation of Control)...")
    
    # Simulate attack transaction - write to safety coil 40001
    attack_tx = {
        "address": 40001,
        "values": [1],
        "function_code": 5,
    }
    result = detector.analyze_traffic([attack_tx])

    print(f"🚨 Alerts detected: {result.anomaly_count}")
    for alert in result.alerts:
        print(f"   - {alert.mitre_name} ({alert.technique}) - Confidence: {alert.confidence:.2f}")
        print(f"     Evidence: {alert.evidence}")


def main():
    parser = argparse.ArgumentParser(description="Modbus Anomaly Agent")
    sub = parser.add_subparsers(dest="command")

    sim_p = sub.add_parser("simulate", help="Run PLC simulator only")
    demo_p = sub.add_parser("demo", help="Run demo with simulated attack")
    tty_p = sub.add_parser("telemetry", help="Run demo showing PLC telemetry")
    
    tty_p.add_argument("--target", default="127.0.0.1")
    tty_p.add_argument("--port", type=int, default=5020)
    tty_p.add_argument("--duration", type=int, default=10, help="Duration in seconds")
    demo_p.add_argument("--target", default="127.0.0.1")
    demo_p.add_argument("--port", type=int, default=5020)

    args = parser.parse_args()

    if args.command == "simulate":
        PLCSimulator("tank").run()
    elif args.command == "demo":
        run_demo(args.target, args.port)
    elif args.command == "telemetry":
        run_with_telemetry(args.target, args.port, args.duration)

def run_with_telemetry(target: str, port: int, duration: int = 10):
    """Run demo that shows PLC telemetry and anomaly detection."""
    import time
    sim = PLCSimulator("tank")
    detector = AnomalyDetector()
    
    sim.start()
    print(f"🚀 Starting Modbus Anomaly Agent with PLC Telemetry")
    print(f"   Monitoring: {target}:{port}")
    print(f"   Duration: {duration}s")
    print("=" * 60)
    
    for i in range(duration):
        sim.update()
        # Show every 2nd update to reduce noise
        if i % 2 == 0:
            state = sim.get_state_snapshot()
            print(f"\n[Time: {state['timestamp']:.1f}] TELEMETRY:")
            print(f"  Tank Level: {state['tank_level']:.1f}%")
            print(f"  Pump Status: {'ON' if state['pump_status'] else 'OFF'}")
            print(f"  Valve Status: {state['valve_status'].upper()}")
            
        if i == 5:  # Inject attack at 5s mark
            # Simulate attack after 5 seconds
            attack_tx = {"address": 40001, "values": [1], "function_code": 5}
            result = detector.analyze_traffic([attack_tx])
            if result.anomaly_count > 0:
                print(f"\n🚨 ANOMALY DETECTED at {i}s:")
                for alert in result.alerts:
                    print(f"   MITRE {alert.technique}: {alert.mitre_name}")
                    print(f"   Evidence: {alert.evidence}")
        
        time.sleep(1)
    
    print(f"\n{'=' * 60}")
    print("✅ Demo complete. Final state:")
    final = sim.get_state_snapshot()
    print(f"  Tank Level: {final['tank_level']:.1f}%")
    print(f"  Pump Status: {'ON' if final['pump_status'] else 'OFF'}")
    
    sim.stop()


if __name__ == "__main__":
    main()
