# file literally runs all the commands instead of me writing it one by oen

import sys
import subprocess

if len(sys.argv) < 2:
    print("Usage: python compile_and_run.py [circuit_name]")
    sys.exit(1)



name = sys.argv[1] # e.g threshold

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
run(f"circom {name}.circom --r1cs --wasm --sym -o . -l ../node_modules",f"Compiling {name}.circom")
run(f"snarkjs groth16 setup {name}.r1cs pot12_final.ptau {name}_0000.zkey","Groth16 setup")
run(f'snarkjs zkey contribute {name}_0000.zkey {name}_0001.zkey --name="1st" -v',"Contributing to zkey")
run(f"snarkjs zkey export verificationkey {name}_0001.zkey verification_key.json","Exporting verification key")
run(f"node {name}_js/generate_witness.js {name}_js/{name}.wasm input.json witness.wtns","Generating witness")
run(f"snarkjs groth16 prove {name}_0001.zkey witness.wtns proof.json public.json","Proving")
run(f"snarkjs groth16 verify verification_key.json public.json proof.json","Verifying")


print(f"\n------------ DONE: {name} ------------")



