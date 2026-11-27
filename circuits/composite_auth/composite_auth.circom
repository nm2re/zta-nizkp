pragma circom 2.2.3;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

// MAIN COMPOSITE PROOF: This proves 4 things in one proof
//   1. I know a valid credential secret      (Poseidon commitment) -> credential
//   2. My trust score >= a threshold          (threshold check) -> score
//   3. My device posture matches known-good   (Poseidon commitment) -> device fingerprinting
//   4. My clearance level >= required level    (threshold check) -> clearance eg.
// ...without revealing the credential, score, device fingerprint, or clearance.


template CompositeAuth() {
    // Attribute 1: Credential Knowledge

    signal input credentialSecret; // private
    signal input credentialId; // private 64-bit ID, used to check for revocation later
    signal input credentialCommitment; // public


    component credHash = Poseidon(2);
    credHash.inputs[0] <== credentialSecret;
    credHash.inputs[1] <== credentialId;
    credentialCommitment === credHash.out;




    // Attribute 2: Trust score check against the threshold

    signal input trustScore;
    signal input trustThreshold;

    component trustGte = GreaterEqThan(32);
    trustGte.in[0] <== trustScore;
    trustGte.in[1] <== trustThreshold;

    trustGte.out === 1;

    // Attribute 3: Device posture matching

    signal input deviceSecret;
    signal input deviceCommitment;

    component devHash = Poseidon(1);
    devHash.inputs[0] <== deviceSecret;
    deviceCommitment === devHash.out;

    // Attribute 4: Clearable level >= Required (OPTIONAL)
    // Subject to be dropped if its not contributing much and affecting latency

    signal input clearanceLevel;
    signal input requiredClearance;

    component clearGte = GreaterEqThan(32);
    clearGte.in[0] <== clearanceLevel;
    clearGte.in[1] <== requiredClearance;

    clearGte.out === 1;

    // ALL 4 CONSTRAINTS MUST HOLD AND SATISFY FOR IT TO WORK
}

component main {
    public [credentialCommitment, trustThreshold, deviceCommitment, requiredClearance]
} = CompositeAuth();