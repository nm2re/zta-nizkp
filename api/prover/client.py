"""
This is the device side of the Zero Trust Cycle
"""

import json
import requests
from config import Config

# This is the main verifier URL endpoint
VERIFIER_URL = Config.VERIFIER_URL

AUTH_DIR = Config.CIRCUIT_DIR / "composite_auth"
REV_DIR  = Config.CIRCUIT_DIR / "revocation"

RESOURCE = "staff-portal"
def load(folder):
    """
    Reads one proof and its public signals from a circuit folder
    """

    with open(folder / "proof.json") as f:
        proof = json.load(f)

    with open(folder / "public.json") as f:
        public_signals = json.load(f)

    return {"proof": proof, "public_signals": public_signals}




# both proofs in one request

body = {
    "resource": RESOURCE,
    "auth" : load(AUTH_DIR),
    "revocation": load(REV_DIR)
}

response = requests.post(VERIFIER_URL, json=body)
print("Verifier Response:", response.json())