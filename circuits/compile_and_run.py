# file literally runs all the commands instead of me writing it one by one

import sys
import subprocess

if len(sys.argv) < 2:
    print("Usage: python compile_and_run.py [circuit_folder] [circuit_path]")
    sys.exit(1)


# initial/initial.circom
folder = sys.argv[1] # this is the folder [e.g initial]

name = sys.argv[2] # circuit name [e.g initial.circom]
path = f"{folder}/{name}"
def run(cmd, label):
    """
    Runs the shell command and prints the label instead of using subprocess.run()
    for every command.

    check=True stops the script when a command fails -> [REMOVED] since we are documenting
    if there are errors due to circuit's constraints not being met

    :param cmd:
    :param label:
    :return:
    """
    print(f"------{label}------")
    result = subprocess.run(cmd, shell=True)
    print(f"THIS IS THE CODE {result.returncode}")
    if result.returncode != 0:
        print(f"\n[FAILED] Step '{label}' did not succeed")
        print(f"(exit code {result.returncode}).")

        print("If this was on the Witness or Proving Step, the inputs in 'input.json' likely do NOT satisfy the circuit's conditions\nThe Claim being Proven is False")
        sys.exit(1)

# Pipeline
run(f"circom {path}.circom --r1cs --wasm --sym -o {folder} -l ../node_modules",f"Compiling {path}.circom")
run(f"snarkjs groth16 setup {path}.r1cs pot12_final.ptau {path}_0000.zkey","Groth16 setup")
run(f'snarkjs zkey contribute {path}_0000.zkey {path}_0001.zkey --name="1st" -v',"Contributing to zkey")
run(f"snarkjs zkey export verificationkey {path}_0001.zkey {folder}/verification_key.json","Exporting verification key")
run(f"node {path}_js/generate_witness.js {path}_js/{name}.wasm {folder}/input.json {folder}/witness.wtns","Generating witness")
run(f"snarkjs groth16 prove {path}_0001.zkey {folder}/witness.wtns {folder}/proof.json {folder}/public.json","Proving")
run(f"snarkjs groth16 verify {folder}/verification_key.json {folder}/public.json {folder}/proof.json","Verifying")


print(f"\n------------ DONE: {path} ------------")



