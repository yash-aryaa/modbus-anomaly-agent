import json
import urllib.request
import os

class AIExplainer:
    def __init__(self, model="llama3.1:8b", base_url="http://127.0.0.1:11434"):
        self.model = model
        self.base_url = f"{base_url}/api/generate"

    def explain(self, alert_data):
        """
        Takes alert data and returns a plain-English explanation using a local LLM (Ollama).
        """
        prompt = f"""
        You are an Industrial Cybersecurity Expert. Explain the following Modbus alert to an OT operator.
        Be concise, technical but clear, and mention the MITRE ICS technique.

        Alert Data:
        {json.dumps(alert_data, indent=2)}

        Format:
        "Explanation: <text>"
        """

        data = {
            "model": self.model,
            "prompt": prompt,
            "stream": False
        }

        try:
            req = urllib.request.Request(
                self.base_url,
                data=json.dumps(data).encode("utf-8"),
                headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=10) as response:
                result = json.loads(response.read().decode("utf-8"))
                return result.get("response", "Could not generate explanation.").strip()
        except Exception as e:
            # Fallback if Ollama is not running
            return f"Explanation: Anomaly detected in Modbus traffic. {alert_data.get('mitre_id', '')} - {alert_data.get('technique', '')}. Please investigate source {alert_data.get('source_ip', 'unknown')}."

if __name__ == "__main__":
    explainer = AIExplainer()
    sample_alert = {
        "technique": "Manipulation of Control",
        "mitre_id": "T0831",
        "target": "Coil 40001",
        "value": 1,
        "source_ip": "192.168.1.50"
    }
    print(explainer.explain(sample_alert))
