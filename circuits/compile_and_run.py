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
    check=True stops the script when a command fails

    :param cmd:
    :param label:
    :return:
    """
    print(f"------{label}------")
    subprocess.run(cmd,check=True, shell=True)


# Pipeline
run(f"circom {name}.circom --r1cs --wasm --sym -o . -l ../node_modules",f"Compiling {name}.circom")
run(f"snarkjs groth16 setup {name}.r1cs pot12_final.ptau {name}_0000.zkey","Groth16 setup")
run(f'snarkjs zkey contribute {name}_0000.zkey {name}_0001.zkey --name="1st" -v',"Contributing to zkey")
run(f"snarkjs zkey export verificationkey {name}_0001.zkey verification_key.json","Exporting verification key")
run(f"node {name}_js/generate_witness.js {name}_js/{name}.wasm input.json witness.wtns","Generating witness")
run(f"snarkjs groth16 prove {name}_0001.zkey witness.wtns proof.json public.json","Proving")
run(f"snarkjs groth16 verify verification_key.json public.json proof.json","Verifying")


print(f"\n------------ DONE: {name} ------------")



