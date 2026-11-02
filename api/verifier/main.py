"""
Zero Trust Decision Endpoint

The Device will send its proof instead of its secrets.

Order of Execution:

-> Pulls proof and public signals out of the incoming request
-> Writes to temp files
-> Runs snarkjs to verify the proof against the verification key
-> Returns "allow" or "deny" accordingly
"""

from fastapi import FastAPI
import json
import subprocess
from pathlib import Path
from fastapi import FastAPI
from config import Config

app = FastAPI()
VKEY = Config.VKEY


# Temp files which the verifier will write per request

TEMP_PROOF = Config.CIRCUIT_PATH / "temp_proof.json"
TEMP_PUBLIC = Config.CIRCUIT_PATH / "temp_public.json"


@app.post("/verify")
async def verify(data: dict):
    """
    This function basically replies with allow or deny based on the proof it receives.
    It writes the proof + public signals to temp files and verifies time against the verification key
    """
    proof = data["proof"]
    public_signals = data["public_signals"]


    with open(TEMP_PROOF, "w") as f:
        json.dump(proof,f)

    with open(TEMP_PUBLIC, "w") as f:
        json.dump(public_signals,f)


    result = subprocess.run(f"snarkjs groth16 verify {VKEY} {TEMP_PUBLIC} {TEMP_PROOF}", shell=True, capture_output=True, text=True)

    if result.returncode == 0:
        return {"decision": "allow"}
    else:
        return {"decision": "deny"}
