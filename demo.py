# Live demonstration of Zero Trust NIZKP authentication system


# PRE-REQUISITE: The verifier MUST be running in another terminal
# uvicorn api.verifier.main:app --relaod

import time
import json
import subprocess
import requests


VERIFIER_URL = "http://127.0.0.1:8000/verify"
COMPOSITE_DIR = "circuits/composite_auth"


def run(cmd):
    subprocess.run(cmd,shell=True,check=True,capture_output=True)



def banner(text):
    print("\n" + "=" * 50)
    print(text)
    print("=" * 60)



def scenario_valid():
    banner("SCENARIO 1: Valid device -> expected ALLOW")
    with open(f"{COMPOSITE_DIR}/input.json") as f:
        attrs = json.load(f)
        print("\nDevice attributes (PRIVATE - never leave the device):")
        print(f"  credential secret : {attrs['credentialSecret']}")
        print(f"  trust score       : {attrs['trustScore']}    (policy threshold: {attrs['trustThreshold']})")
        print(f"  device fingerprint: {attrs['deviceSecret']}")
        print(f"  clearance level    : {attrs['clearanceLevel']}     (policy requires: {attrs['requiredClearance']})")


    # --- Step 2: generate the proof, with timing breakdown ---
    print("\nGenerating composite zero-knowledge proof...")

    # (a) input generation (Poseidon commitments) - one-time setup
    t_input = time.perf_counter()
    run(f"node {COMPOSITE_DIR}/make_composite_input.js")
    input_ms = (time.perf_counter() - t_input) * 1000

    # (b) witness generation
    t_wit = time.perf_counter()
    run(f"node {COMPOSITE_DIR}/composite_auth_js/generate_witness.js "
        f"{COMPOSITE_DIR}/composite_auth_js/composite_auth.wasm "
        f"{COMPOSITE_DIR}/input.json {COMPOSITE_DIR}/witness.wtns")
    witness_ms = (time.perf_counter() - t_wit) * 1000

    # (c) proof generation - call the in-process prover, read its REAL timing
    result = subprocess.run(
        f"node demo_prove.js "
        f"{COMPOSITE_DIR}/composite_auth_0001.zkey "
        f"{COMPOSITE_DIR}/witness.wtns "
        f"{COMPOSITE_DIR}/proof.json {COMPOSITE_DIR}/public.json",
        shell=True, capture_output=True, text=True, check=True
    )
    prove_ms = None
    for line in result.stdout.splitlines():
        if line.startswith("PROVE_MS:"):
            prove_ms = float(line.split(":")[1])

    total_ms = input_ms + witness_ms + prove_ms

    print("\nTiming breakdown:")
    print(f"  input / commitments : {input_ms:7.0f} ms  (one-time enrollment; includes Node startup)")
    print(f"  witness generation  : {witness_ms:7.0f} ms  (includes Node startup)")
    print(f"  proof generation    : {prove_ms:7.0f} ms  (pure Groth16, measured in-process)")
    print(f"  ---------------------------------")
    print(f"  total               : {total_ms:7.0f} ms")

    # --- Step 3: show the request carries NO secrets ---
    with open(f"{COMPOSITE_DIR}/proof.json") as f:
        proof = json.load(f)
    with open(f"{COMPOSITE_DIR}/public.json") as f:
        public_signals = json.load(f)

    print("\nSending to verifier. The request contains ONLY:")
    print("  - the cryptographic proof")
    print("  - public signals (commitments and thresholds)")
    print("None of the private attributes above are transmitted.")

    # --- Step 4: POST to verifier, show decision ---
    body = {"proof": proof, "public_signals": public_signals}
    response = requests.post(VERIFIER_URL, json=body)
    decision = response.json()["decision"]

    print("\n>>> VERIFIER DECISION:", decision.upper())



def scenario_low_trust():
    banner("SCENARIO 2: Non-compliant device (low trust) -> expected DENY")

    # generate a low-trust input (trust score 50, below threshold 70)
    run(f"node {COMPOSITE_DIR}/make_composite_input_lowtrust.js")

    with open(f"{COMPOSITE_DIR}/input.json") as f:
        attrs = json.load(f)

    print("\nDevice attributes (PRIVATE):")
    print(f"  trust score       : {attrs['trustScore']}    (policy threshold: {attrs['trustThreshold']})")
    print("  (trust score is BELOW the required threshold)")

    print("\nAttempting to generate composite proof...")
    try:
        run(f"node {COMPOSITE_DIR}/composite_auth_js/generate_witness.js "
            f"{COMPOSITE_DIR}/composite_auth_js/composite_auth.wasm "
            f"{COMPOSITE_DIR}/input.json {COMPOSITE_DIR}/witness.wtns")
        # if we reach here, something is wrong — proof should NOT generate
        print(">>> Unexpected: proof generated (should have failed)")
    except subprocess.CalledProcessError:
        print(">>> Proof generation FAILED as expected:")
        print(">>> The device cannot prove trust >= 70 when its actual score is 50.")
        print(">>> ACCESS DENIED - no valid proof can be produced.")


if __name__ == "__main__":
    banner("Zero Trust NIZKP Authentication - Live Demo")
    print("Ensure the verifier is running: uvicorn api.verifier.main:app --reload")
    scenario_valid()