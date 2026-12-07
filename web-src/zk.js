// Browser entry: exposes the shared input builders and circom's witness calculator as window.ZK
const { compositeInput } = require("../circuits/composite_auth/inputs.js");
const { buildRevocationTree } = require("../circuits/revocation/tree.js");
const buildWitnessCalculator = require("../circuits/composite_auth/composite_auth_js/witness_calculator.js");


// Builds the revocation input from the published list; null input means revoked
async function revocationInput(revoked, credentialId, credentialSecret) {
    const t = await buildRevocationTree(revoked);
    return { root: t.root.toString(), input: t.revocationInput(credentialId, credentialSecret) };
}

module.exports = { compositeInput, revocationInput, buildWitnessCalculator };