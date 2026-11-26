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
import tempfile
from pathlib import Path
from fastapi import FastAPI
from config import Config


app = FastAPI()
VKEY = Config.VKEY





@app.post("/verify")
async def verify(data: dict):
    """
    This function basically replies with allow or deny based on the proof it receives.
    It writes the proof + public signals to temp files and verifies time against the verification key
    (Update) Each request gets its own temporary folder so that simultaneous requests cannot overwrite each other's file.

    Folder and file are deleted automatically once the request is done
    """

    proof = data["proof"]
    public_signals = data["public_signals"]
    # private folder for this request only
    with tempfile.TemporaryDirectory() as tmp:
        proof_path = Path(tmp) / "proof.json"
        public_path = Path(tmp) / "public.json"

        with open(proof_path, "w") as f:
            json.dump(proof, f)

        with open(public_path, "w") as f:
            json.dump(public_signals, f)

        result = subprocess.run(
            f'snarkjs groth16 verify "{VKEY}" "{public_path}" "{proof_path}"',
            shell=True, capture_output=True, text=True
        )

    if result.returncode == 0:
        return {"decision": "allow"}
    else:
        return {"decision": "deny"}
