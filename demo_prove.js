const snarkjs = require("snarkjs");
const fs = require("fs");

async function main() {
    // paths passed as arguments, or hardcoded to composite
    const zkeyPath = process.argv[2];
    const witnessPath = process.argv[3];

    // read the witness

    // Warm up
    await snarkjs.groth16.prove(zkeyPath, witnessPath);
    // time ONLY the proving
    const t0 = performance.now();
    const { proof, publicSignals } = await snarkjs.groth16.prove(zkeyPath, witnessPath);
    const ms = performance.now() - t0;

    // write the proof/public out so Python can use them
    fs.writeFileSync(process.argv[4], JSON.stringify(proof));
    fs.writeFileSync(process.argv[5], JSON.stringify(publicSignals));

    // print the timing in a parseable form for Python to read
    console.log(`PROVE_MS:${ms.toFixed(2)}`);

    process.exit(0);
}
main();