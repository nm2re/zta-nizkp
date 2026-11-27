"""
Zero Trust Decision Endpoint

The Device will send its proof instead of its secrets.

Order of Execution:

-> Pulls proof and public signals out of the incoming request
-> Writes to temp files
-> Runs snarkjs to verify the proof against the verification key
-> Returns "allow" or "deny" accordingly
"""

import json
import subprocess
import tempfile
from pathlib import Path
from fastapi import FastAPI
from config import Config


app = FastAPI()
VKEY = Config.VKEY

# Verification keys and trusted revocation root

AUTH_VKEY = Config.CIRCUIT_DIR / "composite_auth" / "verification_key.json"
REV_VKEY  = Config.CIRCUIT_DIR / "revocation" / "verification_key.json"
ROOT_FILE = Config.CIRCUIT_DIR / "revocation" / "revocation_root.json"

# Positions inside each proof's public signals
AUTH_COMMITMENT_IDX = 0
REV_COMMITMENT_IDX  = 0
REV_ROOT_IDX        = 1


def verify_proof(vkey, proof, public_signals):
    """
    Verifies one Groth16 proof in its own temporary folder.
    Returns True if snarkjs accepts it, otherwise False.
    """
    with tempfile.TemporaryDirectory() as tmp:
        proof_path = Path(tmp) / "proof.json"
        public_path = Path(tmp) / "public.json"

        with open(proof_path, "w") as f:
            json.dump(proof, f)

        with open(public_path, "w") as f:
            json.dump(public_signals, f)

        result = subprocess.run(f'snarkjs groth16 verify "{vkey}" "{public_path}" "{proof_path}"',shell=True, capture_output=True, text=True)

    return result.returncode == 0


def trusted_root():
    """Reads the currently published revocation root."""
    with open(ROOT_FILE) as f:
        return json.load(f)["root"]


@app.post("/verify")
async def verify(data: dict):
    """
    This function basically replies with allow or deny based on the proof it receives.
    It writes the proof + public signals to temp files and verifies time against the verification key
    (Update) Each request gets its own temporary folder so that simultaneous requests cannot overwrite each other's file.

    Folder and file are deleted automatically once the request is done

    ONLY ALLOW ACCESS IF THE FOLLOWING IS ACHIEVED:
    - Composite Authentication is VALID
    - Revocation Proof is VALID
    - Both proofs have the SAME credential commitment
    - Revocation Proof uses currently TRUSTED root

    """

    auth = data["auth"]
    rev = data["revocation"]

    if not verify_proof(AUTH_VKEY, auth["proof"], auth["public_signals"]):
        return {"decision": "deny", "reason": "invalid authentication proof"}

    if not verify_proof(REV_VKEY, rev["proof"], rev["public_signals"]):
        return {"decision": "deny", "reason": "invalid revocation proof"}

    if auth["public_signals"][AUTH_COMMITMENT_IDX] != rev["public_signals"][REV_COMMITMENT_IDX]:
        return {"decision": "deny", "reason": "proofs refer to different credentials"}

    if rev["public_signals"][REV_ROOT_IDX] != trusted_root():
        return {"decision": "deny", "reason": "stale or untrusted revocation root"}

    return {"decision": "allow"}