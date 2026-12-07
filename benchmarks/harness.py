"""
###############
[LEGACY FILE]
###############
This file is used to test how long the Zero Knowledge Proof will take.
It will run the prove-and-verify cycle according to the config (which is RUN = 100 as default) and will report the
typical time and slow case times
"""

import time
import subprocess
import statistics
from config import Config

def run(cmd):
    """
    This raises if the command fails such that a broken run is not able to fill the timings
    :param cmd:
    :return:
    """
    subprocess.run(cmd, check=True, shell=True)

class Timings:
    prove = []
    verify = []

for i in range(Config.RUNS):
    # witness generation for each run
    run([Config.NODE, str(Config.WITNESS_GEN), str(Config.WASM), str(Config.INPUT), str(Config.WITNESS)])

    # timed proof generation
    t0 = time.perf_counter() # initial timing
    run([Config.SNARKJS, Config.GROTH16, "prove", str(Config.ZKEY), str(Config.WITNESS), str(Config.PROOF), str(Config.PUBLIC)])

    # Essentially, this stores how long the proof took
    # “how many seconds did prove take (after − before), expressed in milliseconds (× 1000).”
    Timings.prove.append((time.perf_counter() - t0) * 1000) # perf_counter() returns seconds so converting it to ms /// current - initial timing

    # timed verify generation
    t1 = time.perf_counter()
    run([Config.SNARKJS, Config.GROTH16, "verify", str(Config.VKEY), str(Config.PUBLIC), str(Config.PROOF)])
    Timings.verify.append((time.perf_counter() - t1) * 1000)


def percentile(data, p):
    return statistics.quantiles(data, n=100)[p-1]


for label, data in [("Proof generation", Timings.prove), ("Verification", Timings.verify)]:
    print(f"\n{label} (ms, n={Config.RUNS})")
    print(f"  p50: {percentile(data, 50):.2f}")
    print(f"  p95: {percentile(data, 95):.2f}")
    print(f"  p99: {percentile(data, 99):.2f}")
    print(f"  min: {min(data):.2f}   max: {max(data):.2f}")




