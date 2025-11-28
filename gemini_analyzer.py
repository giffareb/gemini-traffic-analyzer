from google import genai
from google.genai import types
import json
import platform
import datetime

class GeminiAnalyzer:
    def __init__(self, api_key):
        self.api_key = api_key
        try:
            self.client = genai.Client(api_key=self.api_key)
        except Exception as e:
            print(f"Error configuring Gemini: {e}")
            self.client = None

    def analyze_traffic(self, connections):
        if not self.client:
            return {"error": "Gemini client not configured correctly."}

        # Prepare the data
        machine_summary = {
            "hostname": platform.node(),
            "os": platform.system() + " " + platform.release(),
            "time": datetime.datetime.now().isoformat(),
            "total_connections_analyzed": len(connections)
        }

        prompt_data = {
            "machine_summary": machine_summary,
            "connections": connections
        }

        prompt = f"""
        You are a cybersecurity expert analyzing network traffic from a Windows machine.
        Analyze the following JSON data representing outbound connections.
        Identify any suspicious or malicious activity.
        
        For each connection that looks suspicious, explain why.
        If a connection looks safe, you can briefly mention it or group them.
        
        Provide a risk assessment (LOW, MEDIUM, HIGH, CRITICAL) for the overall snapshot.
        
        Return your response in pure JSON format with the following structure:
        {{
            "overall_risk": "LOW/MEDIUM/HIGH/CRITICAL",
            "summary": "Brief summary of the analysis",
            "suspicious_connections": [
                {{
                    "pid": 123,
                    "process_name": "exe_name",
                    "reason": "Why it is suspicious"
                }}
            ]
        }}
        
        Do not include markdown formatting like ```json ... ```, just the raw JSON string.
        
        Data:
        {json.dumps(prompt_data, indent=2)}
        """

        try:
            model_id = self._get_best_model()
            print(f"Using Gemini model: {model_id}")

            response = self.client.models.generate_content(
                model=model_id, 
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json"
                )
            )
            
            text = response.text.strip()
            # Clean up potential markdown code blocks
            if text.startswith("```json"):
                text = text[7:]
            if text.endswith("```"):
                text = text[:-3]
            
            return json.loads(text)
        except Exception as e:
            print(f"Analysis error: {e}")
            return {"error": f"Analysis failed: {str(e)}"}

    def _get_best_model(self):
        # User explicitly requested gemini-2.5-flash
        preferred_order = [
            "gemini-2.5-flash",
            "gemini-2.0-flash-exp",
            "gemini-1.5-flash",
            "gemini-1.5-flash-001",
            "gemini-1.5-pro"
        ]

        try:
            # Try to list models to see what's available
            # Note: The object structure depends on the SDK version. 
            # We will try to find matches in the list.
            available_models = []
            try:
                for m in self.client.models.list():
                    # In some SDK versions, m.name is the full path "models/..."
                    # We'll just collect names.
                    if hasattr(m, 'name'):
                        available_models.append(m.name)
            except Exception as e:
                print(f"Warning: Could not list models: {e}")
            
            if not available_models:
                # If listing fails, just return the user's preferred model
                return preferred_order[0]

            print(f"Available models: {available_models}")

            # Look for preferred models in the available list
            for pref in preferred_order:
                for avail in available_models:
                    # Check for exact match or "models/" prefix match
                    if avail == pref or avail == f"models/{pref}":
                        return avail
            
            # If we are here, we didn't find our preferred models in the list.
            # However, sometimes the list is incomplete or the model is experimental.
            # We will force the user's preference if we found nothing better.
            return preferred_order[0]

        except Exception as e:
            print(f"Error selecting model: {e}")
            return preferred_order[0]

if __name__ == "__main__":
    print("Gemini Analyzer Module (google-genai SDK)")
