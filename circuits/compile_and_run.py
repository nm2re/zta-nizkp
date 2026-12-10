"""
file literally runs all the commands instead of me writing it one by one
"""
import secrets
import sys
import subprocess
import os
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import Config

if len(sys.argv) < 3:
    print("Usage: python compile_and_run.py [circuit_folder] [circuit_path] [--prove-only]")
    sys.exit(1)

# initial/initial.circom
folder = sys.argv[1] # this is the folder [e.g initial]
name = sys.argv[2] # circuit name [e.g initial.circom]
prove_only = "--prove-only" in sys.argv # for --prove-only flag

path = f"{folder}/{name}"
PTAU = "pot14_final.ptau"

def run(cmd, label):
    """
    Runs the shell command and prints the label instead of using subprocess.run()
    for every command.

    check=True stops the script when a command fails -> [REMOVED] since we are documenting
    if there are errors due to circuit's constraints not being met
    """
    print(f"------> {label}")
    result = subprocess.run(cmd, shell=True)
    if result.returncode != 0:
        print(f"\n[FAILED] Step '{label}' did not succeed (exit code {result.returncode})")

        if label in ("Generating witness", "Proving"):
            print("The inputs in input.json likely do NOT satisfy the circuit's constraints: ")
            print("The claim being proven is FALSE")
        sys.exit(1)



if prove_only:
    # keys must already exist from one of the earlier builds

    if not os.path.exists(f"{path}_0001.zkey"):
        print(f"[FAILED] {path}_0001.zkey not found. Run a full build first (without --prove-only)")
        sys.exit(1)

else:
    os.makedirs(folder, exist_ok=True)
    run(f"circom {path}.circom --r1cs --wasm --sym -o {folder} -l ../node_modules",
        f"Compiling {path}.circom")
    run(f"{Config.SNARKJS} groth16 setup {path}.r1cs {PTAU} {path}_0000.zkey",
        "Groth16 setup")



    # random entropy for the contribution, so there is no interactive prompt
    entropy = secrets.token_hex(32)
    run(f'{Config.SNARKJS} zkey contribute {path}_0000.zkey {path}_0001.zkey --name="1st" -e="{entropy}"',
        "Contributing to zkey")
    run(f"{Config.SNARKJS} zkey export verificationkey {path}_0001.zkey {folder}/verification_key.json",
        "Exporting verification key")



run(f"node {path}_js/generate_witness.js {path}_js/{name}.wasm "
    f"{folder}/input.json {folder}/witness.wtns",
    "Generating witness")


run(f"{Config.SNARKJS} groth16 prove {path}_0001.zkey {folder}/witness.wtns "
    f"{folder}/proof.json {folder}/public.json",
    "Proving")


run(f"{Config.SNARKJS} groth16 verify {folder}/verification_key.json "
    f"{folder}/public.json {folder}/proof.json",
    "Verifying")


mode = "prove-only" if prove_only else "full build"
print(f"\nDONE: {path} ({mode})")



