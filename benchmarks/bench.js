/*
One Re-usable Benchmark
 */


// Usage: node bench.js <circuit>     e.g. node bench.js composite
const snarkjs = require("snarkjs");
const fs = require("fs");
const circuits = require("./circuits.js");


const RUNS = 100;

// Turns one array of timings into summary statistics, keeping the raw values.
function summarise(data) {
    const sorted = [...data].sort((a, b) => a - b);
    const mean = data.reduce((s, x) => s + x, 0) / data.length;
    const sd = Math.sqrt(data.reduce((s, x) => s + (x - mean) ** 2, 0) / (data.length - 1));
    const at = p => Number(sorted[Math.ceil(sorted.length * p) - 1].toFixed(2));
    return {
        mean: Number(mean.toFixed(2)),
        sd: Number(sd.toFixed(2)),
        p50: at(0.50), p95: at(0.95), p99: at(0.99),
        min: Number(sorted[0].toFixed(2)),
        max: Number(sorted[sorted.length - 1].toFixed(2)),
        raw: data.map(x => Number(x.toFixed(3))),   // kept in run order
    };
}

function printRow(label, s) {
    console.log(`  ${label.padEnd(8)} mean ${s.mean} ± ${s.sd}  |  ` +
        `p50 ${s.p50}  p95 ${s.p95}  p99 ${s.p99}  |  min ${s.min}  max ${s.max}`);
}

async function main() {
    const name = process.argv[2];
    const cfg = circuits[name];
    if (!cfg) {
        console.log("Unknown circuit:", name);
        console.log("Available:", Object.keys(circuits).join(", "));
        process.exit(1);
    }

    // --- loaded once, outside the timed region ---
    const input = JSON.parse(fs.readFileSync(cfg.input, "utf8"));
    const vKey = JSON.parse(fs.readFileSync(cfg.vkey, "utf8"));

    const witnessTimes = [];
    const proveTimes = [];
    const verifyTimes = [];

    // --- warm-up (discarded): JIT, file caching, key loading, worker threads ---
    const WARMUP = 5;
    console.log(`Warming up (${name}, ${WARMUP} runs)...`);
    for (let w = 0; w < WARMUP; w++) {
        await snarkjs.wtns.calculate(input, cfg.wasm, "temp.wtns");
        const warm = await snarkjs.groth16.prove(cfg.zkey, "temp.wtns");
        if (!(await snarkjs.groth16.verify(vKey, warm.publicSignals, warm.proof))) {
            throw new Error("Warm-up proof failed to verify — keys and circuit are out of sync. Rebuild this circuit.");
        }
    }

    // --- timed loop ---
    console.log(`Running ${RUNS} timed runs...`);
    for (let i = 0; i < RUNS; i++) {
        const t0 = performance.now();
        await snarkjs.wtns.calculate(input, cfg.wasm, "temp.wtns");
        witnessTimes.push(performance.now() - t0);

        const t1 = performance.now();
        const { proof, publicSignals } = await snarkjs.groth16.prove(cfg.zkey, "temp.wtns");
        proveTimes.push(performance.now() - t1);

        const t2 = performance.now();
        const ok = await snarkjs.groth16.verify(vKey, publicSignals, proof);
        verifyTimes.push(performance.now() - t2);
        if (!ok) throw new Error(`Run ${i}: proof failed verification`);
    }

    const results = {
        circuit: name,
        runs: RUNS,
        warmup: WARMUP,
        date: new Date().toISOString(),
        node: process.version,
        platform: `${process.platform} ${process.arch}`,
        witness: summarise(witnessTimes),
        proof: summarise(proveTimes),
        verify: summarise(verifyTimes),
    };

    console.log(`\n${name} (ms, n=${RUNS})`);
    printRow("witness", results.witness);
    printRow("proof", results.proof);
    printRow("verify", results.verify);

    // a timestamped copy of every run, plus the latest result
    const stamp = results.date.replace(/[:.]/g, "-");
    fs.mkdirSync("results/history", { recursive: true });
    fs.writeFileSync(`results/history/${name}_${stamp}.json`, JSON.stringify(results, null, 2));
    fs.writeFileSync(`results/${name}.json`, JSON.stringify(results, null, 2));
    console.log(`\nSaved results/${name}.json and results/history/${name}_${stamp}.json`);

    process.exit(0);
}

main().catch(err => {
    console.error("ERROR:", err.message);
    process.exit(1);
});
