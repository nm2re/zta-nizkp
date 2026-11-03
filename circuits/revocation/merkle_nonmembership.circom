pragma circom 2.2.3;

include "circomlib/circuits/poseidon.circom";

// Verification of ONE leaf that it is in the Merkle tree


template MerkleProof(depth) {

    signal input leaf; // value to be proven
    signal input root;
    signal input siblings[depth]; // one sibling per level
    signal input pathIndices[depth]; // 0 - left, 1 - right


    // Computing hash level by level
    // cur[0] is the leaf; cur[depth] will become equal to the root

    signal cur[depth + 1];
    cur[0] <== leaf;


    // One Poseidon hash per level

    component hashers[depth];

    signal left[depth];
    signal right[depth];
    for (var i = 0; i<depth; i++) {
        pathIndices[i] * (pathIndices[i] - 1) === 0;

        left[i] <== cur[i] + pathIndices[i] * (siblings[i] - cur[i]);
        right[i] <== siblings[i] + pathIndices[i] * (cur[i] - siblings[i]);

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== left[i];
        hashers[i].inputs[1] <== right[i];

        cur[i + 1] <== hashers[i].out;
    }

    // After climbing all levels, the computed hash must equal the root.
    root === cur[depth];
}

component main {public [root]} = MerkleProof(4);