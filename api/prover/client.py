"""
This is the device side of the Zero Trust Cycle
"""

import json
import requests
from config import Config

# This is the main verifier URL endpoint
VERIFIER_URL = "http://127.0.0.1:8000/verify"
# Reading proof generated earlier
with open(Config.PROOF) as f:
    proof = json.load(f)

with open(Config.PUBLIC) as f:
    public_signals = json.load(f)

body = {"proof": proof, "public_signals": public_signals}

# POST
response = requests.post(VERIFIER_URL, json=body)
# printing the decision according to the verification
print("Verifier Response:", response.json())