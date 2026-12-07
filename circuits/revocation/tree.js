// tree.js — shared revocation tree logic (used by authority and device scripts)
const { poseidon2 } = require("poseidon-lite");

const MAX = 2n ** 64n;   // upper sentinel; IDs must be below this
const LEAVES = 16;       // depth 4, fixed by the compiled circuit

// sort BigInts in ascending order
const byValue = (a, b) => (a < b ? -1 : a > b ? 1 : 0);


async function buildRevocationTree(revokedIds) {
    const hash = inputs => poseidon2(inputs);

    // unique, sorted revoked IDs
    const ids = [...new Set(revokedIds.map(String))].map(BigInt).sort(byValue);

    // the circuit has a fixed size: 16 leaves minus the 2 sentinels
    if (ids.length > LEAVES - 2) {
        throw new Error(`Tree full: at most ${LEAVES - 2} revoked IDs fit a depth-4 tree`);
    }

    // leaves = lower sentinel, revoked IDs, then MAX padding up to 16
    const leaves = [0n, ...ids];
    while (leaves.length < LEAVES) leaves.push(MAX);

    // build every level up to the root
    const tree = [leaves];
    let level = leaves;
    while (level.length > 1) {
        const next = [];
        for (let i = 0; i < level.length; i += 2) {
            next.push(hash([level[i], level[i + 1]]));
        }
        tree.push(next);
        level = next;
    }
    const root = level[0];

    function getProof(index) {
        const siblings = [];
        const pathIndices = [];
        let i = index;
        for (let lvl = 0; lvl < tree.length - 1; lvl++) {
            const isRight = i % 2;
            siblings.push(tree[lvl][isRight ? i - 1 : i + 1].toString());
            pathIndices.push(String(isRight));
            i = Math.floor(i / 2);
        }
        return { siblings, pathIndices };
    }

    function findNeighbours(x) {
        for (let i = 0; i < leaves.length - 1; i++) {
            if (leaves[i] < x && x < leaves[i + 1]) {
                return { lowIndex: i, highIndex: i + 1 };
            }
        }
        return null;   // x is revoked (it is a leaf) or out of range
    }

    // Builds the circuit input for one credential, or null if it is revoked
    function revocationInput(credentialId, credentialSecret) {
        const id = BigInt(credentialId);
        const secret = BigInt(credentialSecret);
        const n = findNeighbours(id);
        if (n === null) return null;

        const lowProof = getProof(n.lowIndex);
        const highProof = getProof(n.highIndex);
        return {
            credentialSecret: secret.toString(),
            credentialId: id.toString(),
            credentialCommitment: poseidon2([secret, id]).toString(),
            root: root.toString(),
            low: leaves[n.lowIndex].toString(),
            lowSiblings: lowProof.siblings,
            lowPathIndices: lowProof.pathIndices,
            lowIndex: n.lowIndex.toString(),
            high: leaves[n.highIndex].toString(),
            highSiblings: highProof.siblings,
            highPathIndices: highProof.pathIndices,
            highIndex: n.highIndex.toString(),
        };
    }

    return { ids, leaves, root, getProof, findNeighbours, revocationInput };
}


module.exports = { buildRevocationTree, MAX };