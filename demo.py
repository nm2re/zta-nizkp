"""
demo.py

Live demonstration of privacy-preserving Zero Trust authentication.

PREREQUISITE (separate terminal, repo root):

     HOW TO RUN (SERVER) ---> uvicorn api.verifier.main:app --reload
     HOW TO RUN (CLIENT) ---> py -m api.prover.client (different terminal)
"""

import json
import time
import subprocess
import requests

from config import Config

VERIFIER_URL = Config.VERIFIER_URL
AUTH_DIR = "circuits/composite_auth"
REV_DIR = "circuits/revocation"
RESOURCE = "staff-portal"


def sh(cmd):
    """Run a shell command and return the result (does not stop on failure)."""
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)



def banner(text):
    print("\n" + "=" * 50)
    print(text)
    print("=" * 60)


def witness_and_prove(folder, name, quiet=False):
    """
    Builds the witness and proof for one circuit.
    Returns (witness_ms, prove_ms), or None if the claim cannot be proven.

    quiet=True --> Hides error output (failures during the demo)
    """
    t0 = time.perf_counter()
    r = sh(f"node {folder}/{name}_js/generate_witness.js "
           f"{folder}/{name}_js/{name}.wasm {folder}/input.json {folder}/witness.wtns")
    witness_ms = (time.perf_counter() - t0) * 1000
    if r.returncode != 0:
        if not quiet:
            print(f"[witness failed for {name}]\n{r.stderr.strip()}")
        return None

    r = sh(f"node demo_prove.js {folder}/{name}_0001.zkey {folder}/witness.wtns "
           f"{folder}/proof.json {folder}/public.json")
    if r.returncode != 0:
        if not quiet:
            print(f"[proving failed for {name}]\n{r.stderr.strip()}")
        return None
    prove_ms = next(float(line.split(":")[1])
                    for line in r.stdout.splitlines() if line.startswith("PROVE_MS:"))
    return witness_ms, prove_ms


def build_auth(cred_id, trust, quiet=False):
    """
    Device builds its composite authentication proof.
    """

    sh(f"node {AUTH_DIR}/make_composite_input.js {cred_id} {trust}")
    return witness_and_prove(AUTH_DIR, "composite_auth", quiet)


def build_revocation(cred_id):
    """
    Device builds its non-revocation proof from the published list.
    """

    if sh(f"node {REV_DIR}/make_revocation_input.js {cred_id}").returncode != 0:
        return None   # the credential is on the revoked list
    return witness_and_prove(REV_DIR, "merkle_nonmembership")


def load(folder):
    with open(f"{folder}/proof.json") as f:
        proof = json.load(f)

    with open(f"{folder}/public.json") as f:
        public_signals = json.load(f)

    return {"proof": proof, "public_signals": public_signals}


def send():
    """
    Sends both proofs (and nothing else) to the verifier.
    """
    body = {"resource": RESOURCE, "auth": load(AUTH_DIR), "revocation": load(REV_DIR)}
    r = requests.post(VERIFIER_URL, json=body)
    try:
        return r.json()
    except ValueError:
        return {"error": f"verifier returned status {r.status_code}: {r.text[:200]}"}


def show_timing(label, timing):
    if timing is None:
        print(f"  {label:<22} FAILED - see error above")
        return
    witness_ms, prove_ms = timing
    print(f"{label:<22} witness {witness_ms:6.0f} ms (incl. Node startup) | proof {prove_ms:5.0f} ms (in-process)")


def show_decision(res):
    if "decision" not in res:
        print(f">>> UNEXPECTED VERIFIER RESPONSE: {res}")
        return
    line = f">>> VERIFIER DECISION: {res['decision'].upper()}"
    if "reason" in res:
        line += f"  ({res['reason']})"
    print(line)


def show_attributes():
    with open(f"{AUTH_DIR}/input.json") as f:
        a = json.load(f)
    print("Device attributes (PRIVATE - never leave the device):")
    print(f"  credential ID      : {a['credentialId']}")
    print(f"  trust score        : {a['trustScore']}  (policy requires >= {a['trustThreshold']})")
    print(f"  clearance level    : {a['clearanceLevel']}   (policy requires >= {a['requiredClearance']})")
    print(f"  credential secret, device fingerprint: hidden inside commitments")


# ---------------- scenarios ----------------


# SCENARIO 1
def scenario_valid():
    banner("SCENARIO 1: Compliant, non-revoked device -> expected ALLOW")
    auth = build_auth(50, 85)
    show_attributes()
    rev = build_revocation(50)

    if auth is None or rev is None:
        print(">>> Proof generation failed - nothing sent.")
        return
    print("\nProofs generated:")

    show_timing("authentication", auth)
    show_timing("non-revocation", rev)

    print("\nRequest contains only two proofs and their public signals.")
    print("No attribute values or credential ID are transmitted.")

    show_decision(send())

# SCENARIO 2
def scenario_low_trust():
    banner("SCENARIO 2: Trust score below policy -> stopped at the device")
    result = build_auth(50, 50, quiet=True)
    show_attributes()
    if result is None:
        print("\n>>> The device cannot prove trust >= 70 with a score of 50.")
        print(">>> No valid proof exists, so there is nothing to send. ACCESS DENIED.")
    else:
        print(">>> Unexpected: a proof was produced")


def scenario_revoked():
    banner("SCENARIO 3: Revoked credential (ID 55) -> stopped at the device")
    if build_revocation(55) is None:
        print(">>> Credential 55 is on the published revoked list.")
        print(">>> It sits on a leaf, not in a gap, so no non-revocation proof exists.")
        print(">>> ACCESS DENIED.")
    else:
        print(">>> Unexpected: a proof was produced")


def scenario_mismatched():
    banner("SCENARIO 4: Proofs for different credentials -> rejected by verifier")
    build_auth(50, 85)
    build_revocation(65)

    if build_auth(50, 85) is None or build_revocation(65) is None:
        print(">>> Proof generation failed - nothing sent.")
        return
    print("Authentication proof: credential 50. Revocation proof: credential 65.")
    print("Each proof is valid on its own, but they describe different credentials.")
    show_decision(send())


def scenario_live_revocation():
    banner("SCENARIO 5: Live revocation of credential 50")
    if build_auth(50, 85) is None or build_revocation(50) is None:
        print(">>> Proof generation failed - nothing sent.")
        return
    print("Before revocation:")
    show_decision(send())

    print("\nAuthority revokes credential 50 and publishes a new root...")
    sh(f"node {REV_DIR}/revoke.js add 50")
    print("Device resends its existing proofs:")
    show_decision(send())

    print("\nDevice tries to build a fresh non-revocation proof...")
    if build_revocation(50) is None:
        print(">>> It cannot: credential 50 is now a leaf on the revoked list.")

    print("\nAuthority restores credential 50 for the next scenario...")
    sh(f"node {REV_DIR}/revoke.js remove 50")



def scenario_forged_policy():
    """
    When a device tries to rewrite the policy threshold to get verified
    """
    banner("SCENARIO 6: Device rewrites the policy threshold -> rejected by verifier")

    # generate the input only (no proof yet): trust score 50, threshold 70
    sh(f"node {AUTH_DIR}/make_composite_input.js 50 50")

    # device tampers with its own input by lowering threshold to 40

    with open(f"{AUTH_DIR}/input.json") as f:
        forged = json.load(f)
    forged["trustThreshold"] = "40"
    with open(f"{AUTH_DIR}/input.json", "w") as f:
        json.dump(forged, f, indent=2)

    show_attributes()

    # prove the forged input, and build the revocation proof
    auth = witness_and_prove(AUTH_DIR, "composite_auth")
    rev = build_revocation(50)
    if auth is None or rev is None:
        print(">>> Proof generation failed - nothing sent.")
        return

    print("\nProofs generated:")
    show_timing("authentication", auth)
    show_timing("non-revocation", rev)

    print("\nThe proof is mathematically valid: trust 50 >= threshold 40.")
    print("But the policy requires 70, and the threshold is a public signal the verifier can read.")
    show_decision(send())


def restore():
    """
    Return everything to the valid baseline (credential 50 not revoked).
    """
    sh(f"node {REV_DIR}/revoke.js remove 50")
    build_auth(50, 85)
    build_revocation(50)


HEALTH_URL = VERIFIER_URL.replace("/verify", "/health")

if __name__ == "__main__":
    banner("Zero Trust NIZKP Authentication - Live Demo")
    try:
        requests.get(HEALTH_URL, timeout=2).raise_for_status()
    except requests.exceptions.RequestException:
        print(f"Verifier not reachable at {HEALTH_URL}")
        print("Start it with: uvicorn api.verifier.main:app")
        raise SystemExit(1)

    try:
        scenario_valid()
        scenario_low_trust()
        scenario_revoked()
        scenario_mismatched()
        scenario_live_revocation()
        scenario_forged_policy()
    finally:
        restore()
        print("\nSystem restored to the valid baseline.")