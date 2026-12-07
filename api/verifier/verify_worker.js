/*
Verify worker: keeps snarkjs and the verification keys loaded,
and checks proofs on request. Listens on localhost only.
*/

const PORT = Number(process.env.ZP_WORKER_PORT || 8001);

const http = require("http");
const fs = require("fs");
const path = require("path");
const snarkjs = require("snarkjs");

const PORT = 8001;
const MAX_BODY = 64 * 1024;   // proofs are a few KB; reject anything much larger
const CIRCUITS = path.join(__dirname, "..", "..", "circuits");

// loaded once at startup (restart the worker after rebuilding a circuit)
const VKEYS = {
    auth: JSON.parse(fs.readFileSync(path.join(CIRCUITS, "composite_auth", "verification_key.json"), "utf8")),
    revocation: JSON.parse(fs.readFileSync(path.join(CIRCUITS, "revocation", "verification_key.json"), "utf8")),
};



function reply(res, status, body) {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
}

http.createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/verify") return reply(res, 404, { error: "not found" });

    let body = "";
    req.on("data", chunk => {
        body += chunk;
        if (body.length > MAX_BODY) {
            reply(res, 413, { error: "request too large" });
            req.destroy();
        }
    });

    req.on("end", async () => {
        try {
            const { circuit, proof, public_signals } = JSON.parse(body);
            const vKey = VKEYS[circuit];
            if (!vKey) return reply(res, 400, { valid: false, error: "unknown circuit" });

            const valid = await snarkjs.groth16.verify(vKey, public_signals, proof);
            reply(res, 200, { valid });
        } catch (err) {
            // malformed proofs or JSON are treated as invalid, never as valid
            reply(res, 400, { valid: false, error: err.message });
        }
    });
}).listen(PORT, "127.0.0.1", () => console.log(`Verify worker listening on 127.0.0.1:${PORT}`));