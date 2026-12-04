// Specifically builds input.json for composite_auth.circom


const { buildPoseidon } = require("circomlibjs");
const fs = require("fs");
const path = require("path");

async function main() {

    const poseidon = await buildPoseidon();



    // private secrets
    // Negative Testing
    // - for Trust Score -> 85 to 50 : Checks if it fails or not when its below the threshold
    // - for Clearance Level -> 3n to 1n : Does not qualify for the 2n clearance check
    const credentialSecret = 11111n;
    const credentialId = BigInt(process.argv[2] ?? "50") // credential ID that will be used for revocation
    const deviceSecret = 22222n; // device fingerprint
    const trustScore = BigInt(process.argv[3] ?? "85")
    const clearanceLevel = 3n;


    // computation of poseidon commits

    const credentialCommitment = poseidon.F.toString(poseidon([credentialSecret, credentialId]));
    const deviceCommitment = poseidon.F.toString(poseidon([deviceSecret]));


    // public policy requirements [SUBJECT TO CHANGE]

    // Negative Testing:
    const trustThreshold = 70n; // trust score must be >= 70
    const requiredClearance = 2n; // must have clearance >= 2

    const input = {
        // first attribute

        credentialSecret: credentialSecret.toString(),
        credentialId: credentialId.toString(),
        credentialCommitment: credentialCommitment,

        // second attribute
        trustScore: trustScore.toString(),
        trustThreshold: trustThreshold.toString(),

        // third attribute

        deviceSecret: deviceSecret.toString(),
        deviceCommitment: deviceCommitment,

        // fourth attribute
        clearanceLevel: clearanceLevel.toString(),
        requiredClearance: requiredClearance.toString()
    };

    fs.writeFileSync(path.join(__dirname,"input.json"), JSON.stringify(input, null, 2));
    console.log("Created input.json for composite auth circuit.")
    console.log(input);
}

main();