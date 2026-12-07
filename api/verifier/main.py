"""
Zero Trust Decision Endpoint

The device sends proofs instead of its secrets.

Order of Execution:

-> Validates the request shape (models.py)
-> Asks the verify worker to check the authentication proof
-> Checks the proof's public signals against the access policy
-> Asks the worker to check the revocation proof
-> Checks both proofs refer to the same credential and the trusted root
-> Returns "allow" or "deny" with a reason
"""

import json
import httpx
from fastapi import FastAPI, APIRouter
from config import Config
from .models import VerifyRequest
from .settings import Settings

from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles



app = FastAPI(docs_url=None if Settings.PUBLIC else f"{Settings.BASE_PATH}/docs", redoc_url=None, openapi_url=None if Settings.PUBLIC else f"{Settings.BASE_PATH}/openapi.json")
api = APIRouter(prefix=f"{Settings.BASE_PATH}/api")

client = httpx.AsyncClient(timeout=5)


def load_policy():
    """
    Reads the current access policy per request
    """
    with open(Settings.POLICY_FILE) as f:
        return json.load(f)

async def verify_proof(circuit, proof, public_signals):
    """
    Asks the verify worker to check one proof.
    Returns True only if the worker confirms it is valid.
    Any error or unreachable worker counts as invalid (fail closed).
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


# --------------------- API ENDPOINTS --------------------------


@api.post("/verify")
async def verify(data: VerifyRequest):
    """
    Replies allow or deny for a request containing an authentication proof
    and a revocation proof. Proof checking is done by the verify worker.

    ONLY ALLOW ACCESS IF THE FOLLOWING IS ACHIEVED:
    - Composite Authentication is VALID
    - Proves CURRENT Policy: the trust threshold, and the tier the server assigns
      to the requested resource; known device; enrolled credential
    - Revocation Proof is VALID
    - Both proofs have the SAME credential commitment
    - Revocation Proof uses currently TRUSTED root
    """

    auth = data.auth
    rev = data.revocation

    # exact number of public signals each circuit produces
    if len(auth.public_signals) != Settings.AUTH_SIGNALS or len(rev.public_signals) != Settings.REV_SIGNALS:
        return {"decision": "deny", "reason": "unexpected number of public signals"}




    policy = load_policy()


    # the server decides the required tier from the resource; the device never chooses it
    required = policy["resources"].get(data.resource)
    if required is None:
        return {"decision": "deny", "reason": "unknown resource"}


    if not await verify_proof("auth", auth.proof.model_dump(), auth.public_signals):
        return {"decision": "deny", "reason": "invalid authentication proof"}

    s = auth.public_signals

    if (s[Settings.AUTH_THRESHOLD_INDEX] != policy["trust_threshold"]
            or s[Settings.AUTH_CLEARANCE_INDEX] != str(required)):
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


@api.get("/revocation")
async def revocation():
    """
    Published revocation data the browser needs to build its non-revocation proof
    """
    revoked = json.loads(Settings.REVOKED_LIST_FILE.read_text())["revoked"]
    return {"revoked": revoked, "root": trusted_root()}

@api.get("/health")
async def health():
    """
    Lets clients check the verifier is up, without sending a proof
    """
    return {"status": "ok"}

@api.get("/policy")
async def public_policy():
    """
    The public part of the access policy: the threshold and each resource's tier, never the enrolled lists
    """
    policy = load_policy()
    return {"trust_threshold": policy["trust_threshold"], "resources": policy["resources"]}


app.include_router(api)

@app.get(Settings.BASE_PATH, include_in_schema=False)
async def base_redirect():
    """
    /zero-proof -> /zero-proof/ so the page's relative links resolve correctly
    """
    return RedirectResponse(f"{Settings.BASE_PATH}/")


# the demo page and circuit files; must stay LAST so API routes match first
app.mount(Settings.BASE_PATH, StaticFiles(directory=Settings.WEB_DIR, html=True), name="web")