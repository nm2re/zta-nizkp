# config file
# Main file for configurations

from pathlib import Path
class Config:
    # ROOT = main folder
    ROOT = Path(__file__).parent

    # BASE URLS

    VERIFIER_URL = "http://127.0.0.1:8000/zero-proof/api/verify"

    # --- the circuit name: the ONE thing that actually repeats ---
    # Change this single line when you move from the toy circuit
    # to the real one, and every path below updates automatically.
    CIRCUIT_NAME = "composite_auth"

    # circuits folder and its main artifacts
    CIRCUIT_DIR = ROOT / "circuits"
    CIRCUIT_PATH = CIRCUIT_DIR / CIRCUIT_NAME
    
    # -- main artifacts built from CIRCUIT_NAME
    # f"..." is an f-string: Python drops the value of CIRCUIT_NAME
    # into the {} slots. So "initial" becomes initial.wasm, etc.

    JS_DIR      = CIRCUIT_PATH / f"{CIRCUIT_NAME}_js"
    WASM        = JS_DIR / f"{CIRCUIT_NAME}.wasm"
    WITNESS_GEN = JS_DIR / "generate_witness.js"
    ZKEY        = CIRCUIT_PATH / f"{CIRCUIT_NAME}_0001.zkey"
    VKEY        = CIRCUIT_PATH / "verification_key.json"
    INPUT       = CIRCUIT_PATH / "input.json"

    # files written out by harness each run

    WITNESS = CIRCUIT_PATH / "witness.wtns"
    PROOF   = CIRCUIT_PATH / "proof.json"
    PUBLIC  = CIRCUIT_PATH / "public.json"

    # -- CLI tool names for algorithms

    SNARKJS = "snarkjs"
    NODE = "node"
    GROTH16 = "groth16"

    RUNS = 100




