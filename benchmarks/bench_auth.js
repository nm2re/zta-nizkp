/*

////////////////////
[LEGACY FILE]
///////////////////

Combined Authorization Benchmark for a full One timed run.

-> Devices makes a full composite proof and sets with its stored revocation proof
-> Verifier returns a decision


USAGE: node bench_auth.js [FROM benchmarks/]
 */


const snarkjs = require("snarkjs");
const fs = require("fs");
const path = require("path");
const circuits = require("./circuits.js");

const RUNS = 100;
const WARMUP = 5;
const BUDGET_MS = 100;
const VERIFIER_URL = "http://127.0.0.1:8000/zero-proof/api/verify";
const REV_DIR = path.join(__dirname, "..", "circuits", "revocation");


// nearest rank percentiles statistics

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
        raw: data.map(x => Number(x.toFixed(3))),
    };
}

async function main() {

    const cfg = circuits.composite;

    // device state to load

    const input = JSON.parse(fs.readFileSync(cfg.input, "utf-8"))
    const builder = require(path.resolve(path.dirname(cfg.wasm), "witness_calculator.js"));
    const wc = await builder(fs.readFileSync(cfg.wasm));
    const zkey = { type: "mem", data: fs.readFileSync(cfg.zkey) };   // proving key kept in memory

    // revocation proof

    const revocation = {

        proof: JSON.parse(fs.readFileSync(path.join(REV_DIR, "proof.json"), "utf8")),
        public_signals: JSON.parse(fs.readFileSync(path.join(REV_DIR, "public.json"), "utf8")),
    };

    // full auth cycle

    async function authorise() {
        const t0 = performance.now()
        const wtns = {
            type : "mem", data: await wc.calculateWTNSBin(input, 0)
        };

        const t1 = performance.now()

        const {proof, publicSignals } = await snarkjs.groth16.prove(zkey, wtns);
        const t2 = performance.now()


        const res = await fetch(VERIFIER_URL, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ resource: "staff-portal", auth: { proof, public_signals: publicSignals }, revocation }),
        });
        const result = await res.json();
        const t3 = performance.now();


        // dont records runs which dont pass [ALLOW]
        if (result.decision !== "allow") {
            throw new Error(`Expected allow, got ${JSON.stringify(result)}. Restore valid inputs first.`);
        }
        return { witness: t1 - t0, proof: t2 - t1, request: t3 - t2, total: t3 - t0 };
    }

    console.log(`Warming up (${WARMUP} authorizations)...`);
    for (let w = 0; w < WARMUP; w++) await authorise();

    console.log(`Running ${RUNS} timed authorizations...`);
    const times = { witness: [], proof: [], request: [], total: [] };
    for (let i = 0; i < RUNS; i++) {
        const t = await authorise();
        for (const k in times) times[k].push(t[k]);
    }

    const date = new Date().toISOString();
    const results = {
        benchmark: "authorization",
        runs: RUNS,
        warmup: WARMUP,
        date,
        node: process.version,
        platform: `${process.platform} ${process.arch}`,
        within_budget_pct: Number((times.total.filter(x => x < BUDGET_MS).length / RUNS * 100).toFixed(1)),
    };
    for (const k in times) results[k] = summarise(times[k]);

    console.log(`\nauthorization (ms, n=${RUNS})`);
    for (const k of ["witness", "proof", "request", "total"]) {
        const s = results[k];
        console.log(`  ${k.padEnd(8)} median ${s.p50}  mean ${s.mean} ± ${s.sd}  |  p95 ${s.p95}  p99 ${s.p99}  |  max ${s.max}`);
    }
    console.log(`  within ${BUDGET_MS} ms: ${results.within_budget_pct}%`);

    const stamp = date.replace(/[:.]/g, "-");
    fs.mkdirSync("results/history", { recursive: true });
    fs.writeFileSync(`results/history/authorization_${stamp}.json`, JSON.stringify(results, null, 2));
    console.log(`\nSaved results/history/authorization_${stamp}.json`);

    process.exit(0);
}

main().catch(err => {
    console.error("ERROR:", err.message);
    process.exit(1);
});

