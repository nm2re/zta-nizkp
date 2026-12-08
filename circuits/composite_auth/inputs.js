/*
Builds the composite circuit input. Shared by make_composite_input.js (Node)
Uses poseidon-lite
*/
const { poseidon1, poseidon2 } = require("poseidon-lite");

let poseidonReady = null;

async function compositeInput({ credentialSecret, credentialId, trustScore, trustThreshold,
                                  deviceSecret, clearanceLevel, requiredClearance }) {
    return {
        credentialSecret: String(credentialSecret),
        credentialId: String(credentialId),
        credentialCommitment: poseidon2([BigInt(credentialSecret), BigInt(credentialId)]).toString(),
        trustScore: String(trustScore),
        trustThreshold: String(trustThreshold),
        deviceSecret: String(deviceSecret),
        deviceCommitment: poseidon1([BigInt(deviceSecret)]).toString(),
        clearanceLevel: String(clearanceLevel),
        requiredClearance: String(requiredClearance),
    };
}

module.exports = { compositeInput };