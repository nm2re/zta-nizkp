// revoke.js — the revocation authority
// Usage:
//   node revoke.js add <id>       revoke a credential
//   node revoke.js remove <id>    un-revoke a credential
//   node revoke.js publish        rebuild and republish without changes
const fs = require("fs");
const path = require("path");
const { buildRevocationTree } = require("./tree.js");

const LIST_FILE = path.join(__dirname, "revoked_list.json");
const ROOT_FILE = path.join(__dirname, "revocation_root.json");

async function main() {
    const [action, id] = process.argv.slice(2);

    let revoked = fs.existsSync(LIST_FILE)
        ? JSON.parse(fs.readFileSync(LIST_FILE, "utf8")).revoked
        : [];

    if (action === "add" && id) {
        revoked.push(id);
    } else if (action === "remove" && id) {
        revoked = revoked.filter(x => x !== id);
    } else if (action !== "publish") {
        console.log("Usage: node revoke.js add <id> | remove <id> | publish");
        process.exit(1);
    }

    const t = await buildRevocationTree(revoked);

    // save the cleaned, sorted list and publish the new root
    fs.writeFileSync(LIST_FILE,
        JSON.stringify({ revoked: t.ids.map(String) }, null, 2));
    fs.writeFileSync(ROOT_FILE,
        JSON.stringify({ root: t.root.toString() }, null, 2));

    console.log("Revoked IDs:", t.ids.map(String).join(", ") || "(none)");
    console.log("Published root:", t.root.toString());
}

main();