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

    const leaves = [10n, 25n, 40n, 55n, 70n, 85n, 100n, 115n];

    // building tree level by level
    // starting with bottom level

    const tree = [leaves];
    let level = leaves;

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
}







main();