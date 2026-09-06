import json
from datetime import datetime, timezone
import os

EVIDENCE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'exploits', 'evidence_logs')

# Ensure the evidence directory exists when this module is imported
if not os.path.exists(EVIDENCE_DIR):
    os.makedirs(EVIDENCE_DIR)

def record_evidence(vulnerability, endpoint, method, payload, expected_behavior, observed_behavior, status_code, success, authenticated_user=None):
    """
    Generates a structured JSON evidence record for an exploit attempt.
    This evidence will be used by our AI layer for automatic report generation.
    """
    evidence = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "vulnerability": vulnerability,
        "endpoint": endpoint,
        "method": method,
        "payload": payload,
        "authenticated_user": authenticated_user,
        "expected_behavior": expected_behavior,
        "observed_behavior": observed_behavior,
        "status_code": status_code,
        "success": success
    }

    # Save the evidence to a JSON file
    filename = f"{vulnerability.lower().replace(' ', '_')}_evidence.json"
    filepath = os.path.join(EVIDENCE_DIR, filename)

    existing_evidence = []
    if os.path.exists(filepath):
        try:
            with open(filepath, 'r') as f:
                existing_evidence = json.load(f)
        except json.JSONDecodeError:
            pass

    existing_evidence.append(evidence)

    with open(filepath, 'w') as f:
        json.dump(existing_evidence, f, indent=4)

    print(f"\n[+] Evidence recorded → {filepath}")
    return evidence
