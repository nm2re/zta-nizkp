/* This file computes the correct and accurate Poseidon commitment for a secret then writes it to circuits/input.json to be used by the circuit

WHY this is needed?
Basically the circuit checks commit == Poseidon(secret), this commitment cannot be made up and must be the same
Poseidon hash of the secret, made the same way that the circuit does internally.

This is done using the circomlibjs library in JS
*/
 

const { buildPoseidon } = require("circomlibjs");

const fs = require("fs");


async function main() {
    // The secret value that we want to proof that we have the knowledge of

    const secret = 12345n;

    // building the poseidon hasher

    const poseidon = await buildPoseidon();

    // Hashing secret. Poseidon takes a list of inputs hence the []

    const hash = poseidon([secret]);

    // Poseidon returns the result in an internal field format.
    // This line converts it to a normal decimal number string
    // that input.json and the circuit can read.

    const commitment = poseidon.F.toString(hash);


    const input = {

        secret: secret.toString(),
        commitment: commitment
    };

    // Write to circuits/input.json formatted appropriately


    fs.writeFileSync("input.json", JSON.stringify(input, null ,2));

    console.log("Wrote injut.json");
    console.log(input);

}

main();