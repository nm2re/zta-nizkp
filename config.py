# config file
# Main file for configurations

from pathlib import Path
class Config:
    # ROOT = main folder
    ROOT = Path(__file__).parent

    # --- the circuit name: the ONE thing that actually repeats ---
    # Change this single line when you move from the toy circuit
    # to the real one, and every path below updates automatically.
    CIRCUIT_NAME = "poseidon_commit"

    # circuits folder and its main artifacts

    CIRCUIT_DIR = ROOT / "circuits"

    # -- main artifacts built from CIRCUIT_NAME
    # f"..." is an f-string: Python drops the value of CIRCUIT_NAME
    # into the {} slots. So "initial" becomes initial.wasm, etc.

    JS_DIR = CIRCUIT_DIR / f"{CIRCUIT_NAME}_js"
    WASM = JS_DIR / f"{CIRCUIT_NAME}.wasm"
    WITNESS_GEN = JS_DIR / "generate_witness.js"
    ZKEY = CIRCUIT_DIR / f"{CIRCUIT_NAME}_0001.zkey"
    VKEY = CIRCUIT_DIR / "verification_key.json"
    INPUT = CIRCUIT_DIR / "input.json"

    # files written out by harness each run

    WITNESS = ROOT / "witness.wtns"
    PROOF = ROOT / "proof.json"
    PUBLIC = ROOT / "public.json"

    # -- CLI tool names for algorithms

    SNARKJS = "snarkjs"
    NODE = "node"
    GROTH16 = "groth16"

    RUNS = 100

