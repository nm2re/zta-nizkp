// Builds a poseidon merkle tree from a sorted list of revoked credentials


const { buildPoseidon } = require("circomlibjs");


async function main() {
    const poseidon = await buildPoseidon();
    // Helper: hash one or two values with Poseidon and return as a BigInt
    function hash(inputs) {
        return poseidon.F.toObject(poseidon(inputs));
    }

    // Sorted revoked list
    // This must be sorted in Ascending order

    const MAX = 2n ** 64n;
    // const leaves = [10n, 25n, 40n, 55n, 70n, 85n, 100n, 115n];
    const revoked = [0n, 10n, 25n, 40n, 55n, 70n, 85n, 100n, 115n, MAX, MAX, MAX, MAX, MAX, MAX, MAX];

    // building tree level by level
    // starting with bottom level

    const tree = [revoked];
    let level = revoked;

    // Hashing pairs until only the root remains
    while(level.length > 1) {
        const nextLevel = [];

        // moving current level two at a time, hashing pairs
        for(let i=0; i<level.length; i += 2) {
            nextLevel.push(hash([level[i], level[i+1]]));
        }
        tree.push(nextLevel);
        level = nextLevel;
    }

    // After loop ends, only the root will be left
    const root = level[0];
    console.log("Merkle Root: ", root.toString());


    function getProof(index) {
        const siblings = [];
        const pathIndices = [];
        let i = index;

        for(let level = 0; level < tree.length - 1; level++) {
            const isRightNode = i % 2; // if its not right index -> false -> left index
            const siblingIndex = isRightNode ? i - 1 : i + 1; // if its right index -> i - 1 else i + 1

            siblings.push(tree[level][siblingIndex].toString());
            pathIndices.push(isRightNode);

            i = Math.floor(i / 2);
        }
        return { siblings, pathIndices };
    }

    console.log("Proof for Leaf 3:", getProof(3));


    function verifyProof(leaf, proof, root) {
        let current = leaf

        for(let i=0; i < proof.siblings.length; i++) {
            const sibling = BigInt(proof.siblings[i]);

            // the pathIndices[i] tell us which side `current` was on
            // 0 means current is LEFT -> hash(current, sibling)
            // 1 means current is RIGHT -> hash(sibling, current)

            if(proof.pathIndices[i] === 0) {
                current = hash([current, sibling]);
            }   else {
                current = hash([sibling, current]);
            }
        }

        // After climbing all levels, current == root

        return current === root;
    }

    // find the two adjacent entries beside x
    function findNeighbours(x) {
        for (let i =0; i< revoked.length - 1; i++) {
            if (revoked[i] < x && x < revoked[i+1]) {
                return { lowIndex: i , highIndex: i + 1};
            }
        }

        return null; // null basically means x is invalid or revoked
    }

    function verifyNonMembership(x) {
        // 1. Find the straddling neighbours.
        const n = findNeighbours(x);
        if (n === null) {
            // x equals a revoked entry (or is out of range) -> IS revoked
            return false;
        }

        // 2. Get the actual values at those indices.
        const low  = revoked[n.lowIndex];
        const high = revoked[n.highIndex];

        // 3. Prove BOTH neighbours are really in the tree (membership proofs).
        const lowProof  = getProof(n.lowIndex);
        const highProof = getProof(n.highIndex);
        const lowInTree  = verifyProof(low,  lowProof,  root);
        const highInTree = verifyProof(high, highProof, root);

        // 4. Check ordering: low < x < high.
        const ordered = (low < x) && (x < high);

        // 5. Check adjacency: high is the very next index after low.
        const adjacent = (n.highIndex === n.lowIndex + 1);

        // All four must hold for a valid non-membership proof.
        return lowInTree && highInTree && ordered && adjacent;
    }

   // tests
    console.log("50 not revoked?", verifyNonMembership(50n));   // expect true
    console.log("55 not revoked?", verifyNonMembership(55n));   // expect false (55 IS revoked)
    console.log("5 not revoked?",  verifyNonMembership(5n));    // expect true (between 0 and 10)

    // test: leaf index 3 value is 55n
    const proof = getProof(3);
    console.log("Membership proof for leaf 3 valid?", verifyProof(40n, proof, root));
    console.log("Neighbours for 50 (not revoked):", findNeighbours(50n));
    console.log("Neighbours for 55 (revoked):", findNeighbours(55n));


    // generating input.json for circom membership circuit

    const fs = require("fs");

    const credentialSecret = 11111n;     // same as the composite input
    const credentialId = BigInt(process.argv[2] ?? "50");        // same as the composite input
    const credentialCommitment = poseidon.F.toString(
        poseidon([credentialSecret, credentialId])
    );
    const x = credentialId;


    const n = findNeighbours(x);
    if (n === null) {
        console.log("x is revoked, it cannot build a non-membership proof.");
        process.exitCode = 1; // tells python it failed but script still finishes
    } else {
        // the two neighbour values
        const low = revoked[n.lowIndex];
        const high = revoked[n.highIndex];

        // Merkle proofs for each neighbour
        const lowProof = getProof(n.lowIndex);
        const highProof = getProof(n.highIndex);

        // assemble everything, with field names matching the circuit inputs
        const circuitInput = {
            credentialSecret: credentialSecret.toString(),
            credentialId: credentialId.toString(),
            credentialCommitment: credentialCommitment,
            root: root.toString(),

            low: low.toString(),
            lowSiblings: lowProof.siblings,
            lowPathIndices: lowProof.pathIndices.map(String),
            lowIndex: n.lowIndex.toString(),

            high: high.toString(),
            highSiblings: highProof.siblings,
            highPathIndices: highProof.pathIndices.map(String),
            highIndex: n.highIndex.toString()
        };

        fs.writeFileSync("input.json", JSON.stringify(circuitInput, null, 2));
        console.log("Wrote non-membership input.json for x =", x.toString());


        fs.writeFileSync("revocation_root.json", JSON.stringify({ root: root.toString() }, null, 2));
    }

}
main();
