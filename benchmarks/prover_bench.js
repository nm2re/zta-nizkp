// Measures ACTUAL proof generation latency by calling snarkjs as a library in one process
// There wont be any per proof node startup and only actual cryptography will be measured

///////////////
// [LEGACY FILE]
///////////////

const snarkjs = require("snarkjs");
const fs = require("fs");
const cfg = require("../config.js");


async function main() {
   // this is loaded once before
   //  const input = JSON.parse(fs.readFileSync("../circuits/revocation/input.json", "utf8"));

   // circuit artifacts.
    const input = JSON.parse(fs.readFileSync("../circuits/composite_auth/input.json", "utf8"));
    const wasmPath = "../circuits/composite_auth/composite_auth_js/composite_auth.wasm";
    const zkeyPath = "../circuits/composite_auth/composite_auth_0001.zkey";

   const RUNS = 100;
   const times = [];

    // WARM UP
    // First proof pays one time costs -> JIT compilation, file caching and memory allocation
    console.log("Warming");
    await snarkjs.groth16.fullProve(input, wasmPath, zkeyPath);

    // TIMED LOOP

    const witnessTimes = [];
    const proveTimes = [];

    // warm ups
    await snarkjs.wtns.calculate(input, wasmPath, "temp.wtns");
    await snarkjs.groth16.prove(zkeyPath, "temp.wtns");
    console.log(`Running ${RUNS} timed proofs...`);

    // for (let i=0; i< RUNS; i++) {
    //
    //     const t0 = performance.now(); // start the stopwatch
    //     await snarkjs.groth16.fullProve(input,wasmPath,zkeyPath); // proof
    //     times.push(performance.now() - t0); // elapsed time in ms
    // }

    for (let i = 0; i < RUNS; i++) {
        // --- time witness generation ---
        const t0 = performance.now();
        await snarkjs.wtns.calculate(input, wasmPath, "temp.wtns");
        witnessTimes.push(performance.now() - t0);

        // --- time proof generation ---
        const t1 = performance.now();
        await snarkjs.groth16.prove(zkeyPath, "temp.wtns");
        proveTimes.push(performance.now() - t1);
    }

    // --- stats ---
    // Sort ascending; a percentile is the value at position (fraction * length).
    witnessTimes.sort((a, b) => a - b);
    proveTimes.sort((a, b) => a - b);

    function pct(data, p) {
        return Number(data[Math.floor(data.length * p)].toFixed(2));
    }

    // build a results object for printing AND saving
    const results = {
        circuit: name,
        runs: RUNS,
        witness: {
            p50: pct(witnessTimes, 0.50),
            p95: pct(witnessTimes, 0.95),
            p99: pct(witnessTimes, 0.99),
            min: Number(witnessTimes[0].toFixed(2)),
            max: Number(witnessTimes[witnessTimes.length - 1].toFixed(2)),
        },
        proof: {
            p50: pct(proveTimes, 0.50),
            p95: pct(proveTimes, 0.95),
            p99: pct(proveTimes, 0.99),
            min: Number(proveTimes[0].toFixed(2)),
            max: Number(proveTimes[proveTimes.length - 1].toFixed(2)),
        },
    };

    // print
    console.log(`\nWitness generation (ms, n=${RUNS})`);
    console.log(`  p50: ${results.witness.p50}  p95: ${results.witness.p95}  p99: ${results.witness.p99}`);
    console.log(`\nProof generation (ms, n=${RUNS})`);
    console.log(`  p50: ${results.proof.p50}  p95: ${results.proof.p95}  p99: ${results.proof.p99}`);

    // --- save to results/<name>.json ---
    fs.mkdirSync("results", { recursive: true });   // make the folder if missing
    fs.writeFileSync(`results/${name}.json`, JSON.stringify(results, null, 2));
    console.log(`\nSaved results/${name}.json`);

    process.exit(0);
}


main();