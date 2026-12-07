// make_revocation_input.js the device builds its own non-membership input
// Usage: node make_revocation_input.js <credentialId> [credentialSecret]

const fs = require("fs");
const path = require("path");
const { buildRevocationTree } = require("./tree.js");

const LIST_FILE = path.join(__dirname, "revoked_list.json");
const INPUT_FILE = path.join(__dirname, "input.json");

async function main() {
    const credentialId = BigInt(process.argv[2] ?? "50");
    const credentialSecret = BigInt(process.argv[3] ?? "11111");

    // the device reads the list the authority published
    const revoked = JSON.parse(fs.readFileSync(LIST_FILE, "utf8")).revoked;
    const t = await buildRevocationTree(revoked);

    // input built by the shared tree module (same code the browser uses)
    const input = t.revocationInput(credentialId, credentialSecret);
    if (input === null) {
        console.log(`Credential ${credentialId} is revoked — cannot build a non-membership proof.`);
        process.exitCode = 1;
        return;
    }

    fs.writeFileSync(INPUT_FILE, JSON.stringify(input, null, 2));
    console.log(`Wrote input.json for credential ${credentialId}`);
}

main();