pragma circom 2.2.3;

// Getting the Poseidon hash circuit from circomlib

include "circomlib/circuits/poseidon.circom";

// Proves: "I know a secret whose Poseidon hash equals a public commitment"
// Obviously without revealing the secret itself

template PoseidonCommit() {
    // Main Private input == This is known only to the prover and its never revealed
    signal input secret;

    // Main Public input == This is the commitment, which is known to everyone
    signal input commitment;

    // Poseidon(1) means that a Poseidon hash that takes 1 input
    component hasher = Poseidon(1);

    // Feeding secret into the hash
    hasher.inputs[0] <== secret;

    // Constraint:: --> the hash of the secret
    // If they dont match then a valid proof cannot be generated
    commitment === hasher.out;
}
component main {public [commitment]} = PoseidonCommit();