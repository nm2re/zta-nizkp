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
import httpx
from fastapi import FastAPI
from config import Config
from .models import VerifyRequest
from .settings import Settings



app = FastAPI(docs_url=None if Settings.PUBLIC else "/docs", redoc_url=None, openapi_url=None if Settings.PUBLIC else "/openapi.json")
VKEY = Config.VKEY

client = httpx.AsyncClient(timeout=5)


def load_policy():
    """
    Reads the current access policy per request
    """
    with open(Settings.POLICY_FILE) as f:
        return json.load(f)


async def verify_proof(circuit, proof, public_signals):
    """
    Verifies one Groth16 proof in its own temporary folder.
    Returns True if snarkjs accepts it, otherwise False.
    """
    try:
        r = await client.post(Settings.WORKER_URL, json={
            "circuit": circuit, "proof": proof, "public_signals": public_signals,
        })
        return r.status_code == 200 and r.json().get("valid") is True
    except (httpx.HTTPError, ValueError):
        return False


def trusted_root():
    """Reads the currently published revocation root."""
    with open(Settings.ROOT_FILE) as f:
        return json.load(f)["root"]


@app.post("/verify")
async def verify(data: VerifyRequest):
    """
    This function basically replies with allow or deny based on the proof it receives.
    It writes the proof + public signals to temp files and verifies time against the verification key
    (Update) Each request gets its own temporary folder so that simultaneous requests cannot overwrite each other's file.

    Folder and file are deleted automatically once the request is done

    ONLY ALLOW ACCESS IF THE FOLLOWING IS ACHIEVED:
    - Composite Authentication is VALID
    - Proves CURRENT Policy
    - Revocation Proof is VALID
    - Both proofs have the SAME credential commitment
    - Revocation Proof uses currently TRUSTED root

    """

    auth = data.auth
    rev = data.revocation

    # exact number of public signals each circuit produces
    if len(auth.public_signals) != Settings.AUTH_SIGNALS or len(rev.public_signals) != Settings.REV_SIGNALS:
        return {"decision": "deny", "reason": "unexpected number of public signals"}

    if not await verify_proof("auth", auth.proof.model_dump(), auth.public_signals):
        return {"decision": "deny", "reason": "invalid authentication proof"}



    policy = load_policy()

    s = auth.public_signals

    if (s[Settings.AUTH_THRESHOLD_INDEX] != policy["trust_threshold"]
            or s[Settings.AUTH_CLEARANCE_INDEX] != policy["required_clearance"]):
        return {"decision": "deny", "reason": "proof does not use the current access policy"}

    if s[Settings.AUTH_DEVICE_INDEX] not in policy["known_good_devices"]:
        return {"decision": "deny", "reason": "device posture not recognised"}

    if s[Settings.AUTH_COMMITMENT_INDEX] not in policy["enrolled_credentials"]:
        return {"decision": "deny", "reason": "credential not enrolled"}

    if not await verify_proof("revocation", rev.proof.model_dump(), rev.public_signals):
        return {"decision": "deny", "reason": "invalid revocation proof"}

    if s[Settings.AUTH_COMMITMENT_INDEX] != rev.public_signals[Settings.REV_COMMITMENT_INDEX]:
        return {"decision": "deny", "reason": "proofs refer to different credentials"}

    if rev.public_signals[Settings.REV_ROOT_INDEX] != trusted_root():
        return {"decision": "deny", "reason": "stale or untrusted revocation root"}

    return {"decision": "allow"}