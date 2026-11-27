pragma circom 2.2.3;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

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

// NON-MEMBERSHIP
template NonMembership(depth) {


    // Binding credential to the same commitment as the proof
    signal input credentialSecret;       // private
    signal input credentialId;           // private: the value checked against the revoked list
    signal input credentialCommitment;   // public: must equal Poseidon(secret, id)

    // Recompute the commitment exactly as the composite circuit does
    component credHash = Poseidon(2);
    credHash.inputs[0] <== credentialSecret;
    credHash.inputs[1] <== credentialId;
    credentialCommitment === credHash.out;

    // Range check: the ID must fit in 64 bits so LessThan(64) is sound
    component idBits = Num2Bits(64);
    idBits.in <== credentialId;


    // public: revoked-tree root
    signal input root;

    // low neighbour
    signal input low;
    signal input lowSiblings[depth];
    signal input lowPathIndices[depth];
    signal input lowIndex;

    // high neighbour
    signal input high;
    signal input highSiblings[depth];
    signal input highPathIndices[depth];
    signal input highIndex;

    // Initial Proof::=> LOW is in the Tree
    component lowProof = MerkleProof(depth);
    lowProof.leaf <== low;
    lowProof.root <== root;

    for (var i =0; i < depth; i++) {
        lowProof.siblings[i] <== lowSiblings[i];
        lowProof.pathIndices[i] <== lowPathIndices[i];
    }

    // Second Proof::=> HIGH is in the Tree
    component highProof = MerkleProof(depth);
    highProof.leaf <== high;
    highProof.root <== root;
    for (var i = 0; i < depth; i++) {
        highProof.siblings[i] <== highSiblings[i];
        highProof.pathIndices[i] <== highPathIndices[i];
    }

    // 3. ordering: low < x AND x < high
    component ltLow = LessThan(64);
    ltLow.in[0] <== low;
    ltLow.in[1] <== credentialId;
    ltLow.out === 1;

    component ltHigh = LessThan(64);
    ltHigh.in[0] <== credentialId;
    ltHigh.in[1] <== high;
    ltHigh.out === 1;

    // 4. adjacency: high sits right after low
    highIndex === lowIndex + 1;

}

component main {public [root, credentialCommitment]} = NonMembership(4);