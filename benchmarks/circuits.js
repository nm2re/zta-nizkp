// Main file which holds all file locations



module.exports = {

    input: {
        input: "../circuits/initial/input.json", // test module
        wasm: "../circuits/initial/initial_js/initial.wasm", // test module
        zkey: "../circuits/initial/initial_0001.zkey", // test module
        vkey:  "../circuits/initial/verification_key.json" // test module
    },

    composite: {
        input: "../circuits/composite_auth/input.json",
        wasm:  "../circuits/composite_auth/composite_auth_js/composite_auth.wasm",
        zkey:  "../circuits/composite_auth/composite_auth_0001.zkey",
        vkey:  "../circuits/composite_auth/verification_key.json"
    },
    revocation: {
        input: "../circuits/revocation/input.json",
        wasm:  "../circuits/revocation/merkle_nonmembership_js/merkle_nonmembership.wasm",
        zkey:  "../circuits/revocation/merkle_nonmembership_0001.zkey",
        vkey:  "../circuits/revocation/verification_key.json"
    },
    threshold: {
        input: "../circuits/threshold/input.json",
        wasm:  "../circuits/threshold/threshold_js/threshold.wasm",
        zkey:  "../circuits/threshold/threshold_0001.zkey",
        vkey:  "../circuits/threshold/verification_key.json",
    },
    poseidon: {
        input: "../circuits/poseidon_commit/input.json",
        wasm:  "../circuits/poseidon_commit/poseidon_commit_js/poseidon_commit.wasm",
        zkey:  "../circuits/poseidon_commit/poseidon_commit_0001.zkey",
        vkey:  "../circuits/poseidon_commit/verification_key.json",
    },

}