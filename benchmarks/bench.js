// One reuseable benchmark


const snarkjs = require("snarkjs");
const fs = require("fs");
const circuits = require("./circuits.js");


async function main() {
    const name = process.argv[2];
    const cfg = circuits[name];


    if (!cfg) {
        console.log("Unknown circuit: ", name); process.exit(0);
        console.log("Available: ", Object.keys(circuits).join(", "));
        process.exit(1);
    }

    // --- loaded once, before timing ---
    const input = JSON.parse(fs.readFileSync(cfg.input, "utf8"));
    const wasmPath = cfg.wasm;
    const zkeyPath = cfg.zkey;

    const RUNS = 100;
    const witnessTimes = [];
    const proveTimes = [];

    // --- warm-up (one of each, discarded) ---
    // First run pays one-time costs: JIT, file caching, memory allocation.
    console.log(`Warming up (${name})...`);
    await snarkjs.wtns.calculate(input, wasmPath, "temp.wtns");
    await snarkjs.groth16.prove(zkeyPath, "temp.wtns");

    // --- timed loop ---
    console.log(`Running ${RUNS} timed proofs...`);
    for (let i = 0; i < RUNS; i++) {
        // time witness generation
        const t0 = performance.now();
        await snarkjs.wtns.calculate(input, wasmPath, "temp.wtns");
        witnessTimes.push(performance.now() - t0);

        // time proof generation
        const t1 = performance.now();
        await snarkjs.groth16.prove(zkeyPath, "temp.wtns");
        proveTimes.push(performance.now() - t1);
    }
    // STATS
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
