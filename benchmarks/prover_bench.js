// Measures ACTUAL proof generation latency by calling snarkjs as a library in one process
// There wont be any per proof node startup and only actual cryptography will be measured


const snarkjs = require("snarkjs");
const fs = require("fs");
const cfg = require("../config.js");


async function main() {
   // this is loaded once before
    const input = JSON.parse(fs.readFileSync("../circuits/revocation/input.json", "utf8"));

   // circuit artifacts.
    const wasmPath = "../circuits/revocation/merkle_nonmembership_js/merkle_nonmembership.wasm";
    const zkeyPath = "../circuits/revocation/merkle_nonmembership_0001.zkey";

   const RUNS = 100;
   const times = [];

    // WARM UP
    // First proof pays one time costs -> JIT compilation, file caching and memory allocation
    console.log("Warming");
    await snarkjs.groth16.fullProve(input, wasmPath, zkeyPath);

    // TIMED LOOP

    console.log(`Running ${RUNS} timed proofs...`);

    for (let i=0; i< RUNS; i++) {

        const t0 = performance.now(); // start the stopwatch
        await snarkjs.groth16.fullProve(input,wasmPath,zkeyPath); // proof
        times.push(performance.now() - t0); // elapsed time in ms
    }

    // STATS
    // sort ascending so percentiles are positions in the sorted list

    times.sort((a,b) => a-b);

    // A percentile is "the value below which X% of runs fall".
    // In a sorted list, that's the value at position (fraction * length).
    function pct(p) {
        return times[Math.floor(times.length * p)].toFixed(2);
    }

    console.log(`\nProof generation (ms, n=${RUNS})`);
    console.log(`  p50: ${pct(0.50)}`);
    console.log(`  p95: ${pct(0.95)}`);
    console.log(`  p99: ${pct(0.99)}`);
    console.log(`  min: ${times[0].toFixed(2)}   max: ${times[times.length - 1].toFixed(2)}`);

    // snarkjs keeps background worker threads alive; without this the script
    // hangs instead of exiting cleanly after printing. Forces a clean exit.
    process.exit(0);
}

main();