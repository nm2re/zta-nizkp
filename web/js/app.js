// Sample credentials
const CREDENTIALS = {
    active:  { credentialId: 50, credentialSecret: 11111 },
    revoked: { credentialId: 55, credentialSecret: 11111 },   // on the published revoked list
    unknown: { credentialId: 60, credentialSecret: 11111 },   // never enrolled
};
const OS_IMAGES = { approved: 22222, unapproved: 33333 };
const CLEARANCE = { 1: "guest", 2: "staff", 3: "admin", 4: "root" };
const FILES = {
    authWasm: "artifacts/composite_auth.wasm", authZkey: "artifacts/composite_auth.zkey",
    revWasm: "artifacts/revocation.wasm", revZkey: "artifacts/revocation.zkey",
};
const BUDGET_MS = 100;
const FORGED_THRESHOLD = 40;
const SWAP_CREDENTIAL = 65;

// The verifiers checks
const CHECKS = [
    ["authentication proof is valid", "invalid authentication proof"],
    ["proof uses the current policy", "proof does not use current policy"],
    ["device image is approved", "device posture not recognised"],
    ["credential is enrolled", "credential not enrolled"],
    ["revocation proof is valid", "invalid revocation proof"],
    ["both proofs name the same credential", "proofs refer to different credentials"],
    ["revocation list is the current one", "stale or untrusted revocation root"],
];

// Documents belong to resources. ---> Read from the api endpoint of '/policy'
const LIBRARY = "staff-portal";
const DOCS = [
    ["Handbook", "staff-portal", "Respond within 15 minutes. Escalate if data is involved."],
    ["Vendor access register", "staff-portal", "12 vendors have access. 4 are due for removal."],
    ["Q4 incident review", "admin-console", "2 failed logins from an expired posture check. No data lost."],
    ["Network segmentation plan", "admin-console", "Finance VLAN gets its own gateway in March."],
    ["Key rotation schedule", "root-shell", "Service keys rotate every 30 days, signing keys every 90."],
];

const ATTACKS = [
    ["Forge the threshold", "Trust 50, proved against 40 instead of 70.",
        { trust: 50, forge: true }],
    ["Borrow a revocation proof", "Revoked, with another ID's revocation proof.",
        { cred: "revoked", swap: true }],
    ["Claim a lower tier", "Admin asks for root, proves the admin tier.",
        { resource: "root-shell", claimTier: 3 }],
    ["Use an unapproved OS image", "Valid except the device image.",
        { os: "unapproved" }],
    ["Use an unissued credential", "Valid proof, never enrolled.",
        { cred: "unknown" }],
    ["Just claim a higher score", "Trust 50, proved against 70.",
        { trust: 50 }],
];

// What each public value is, in plain words.
const MEANING = {
    "resource": ["asking for", "what you asked to open"],
    "auth.public_signals[0]": ["sealed ID", "your ID, locked into a code"],
    "auth.public_signals[2]": ["sealed device", "your device, locked into a code"],
    "revocation.public_signals[1]": ["banned-list version", "which list you checked against"],
    "proofs": ["two proofs", "new every request"],
};


// ---------- state ----------

const artifacts = {}, calculators = {}, revCache = new Map();
const device = { cred: "active", os: "approved", clearance: 3, beat: 3000 };
let policy = null, ready = false, session = null, last = null, openDoc = -1, revealed = false;
const serverLog = [];


// ---------- helpers ----------

const $ = id => document.getElementById(id);
const ms = n => `${Math.round(n)} ms`;
const short = v => { v = String(v); return v.length > 18 ? `${v.slice(0, 8)}…${v.slice(-6)}` : v; };
const clock = () => new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
const total = p => p.inputs + p.auth + p.rev + p.verify;
const tierOf = resource => policy.resources[resource];

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
}

function replay(node, cls) {
    node.classList.remove(cls); void node.offsetWidth; node.classList.add(cls);
}


// ---------- proving ----------

async function prove(input, calculator, zkey) {
    const t0 = performance.now();
    const wtns = { type: "mem", data: await calculator.calculateWTNSBin(input, 0) };
    const t1 = performance.now();
    const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, wtns);
    return { proof, publicSignals, witnessMs: t1 - t0, proofMs: performance.now() - t1 };
}

async function revocationProof(published, credentialId, credentialSecret) {
    /* { result, reused }, or null when the credential is revoked */
    const key = `${credentialId}:${credentialSecret}:${published.root}`;
    if (revCache.has(key)) return { result: revCache.get(key), reused: true };
    const rev = await ZK.revocationInput(published.revoked, credentialId, credentialSecret);
    if (rev.input === null) return null;
    const result = await prove(rev.input, calculators.rev, artifacts.revZkey);
    revCache.set(key, result);
    return { result, reused: false };
}

// One request at a time: two proofs running together would each take twice as long.
let queue = Promise.resolve();
const attempt = opts => (queue = queue.then(() => run(opts)).catch(err => ({
    kind: "error", reason: err.message, resource: opts.resource ?? LIBRARY, parts: { inputs: 0, auth: 0, rev: 0, verify: 0 } })));

async function run({ cred = "active", os = "approved", trust = 85, clearance = 3, resource = LIBRARY, claimTier, forge = false, swap = false }) {
    /* One full authorization. Returns { kind: allow | deny | device | error, reason, failAt, parts, input, body } */
    const c = CREDENTIALS[cred];
    const required = claimTier ?? tierOf(resource);      // claimTier: only the "lower tier" attack lies about it
    const threshold = forge ? FORGED_THRESHOLD : policy.trust_threshold;
    const parts = { inputs: 0, auth: 0, rev: 0, verify: 0 };
    const published = fetch("api/revocation").then(r => r.json());
    published.catch(() => {});    // if we return early it's never awaited; a failure is still raised where it is awaited

    const t0 = performance.now();
    const input = await ZK.compositeInput({
        credentialSecret: c.credentialSecret, credentialId: c.credentialId, deviceSecret: OS_IMAGES[os],
        trustScore: trust, clearanceLevel: clearance, trustThreshold: threshold, requiredClearance: required,
    });
    parts.inputs = performance.now() - t0;
    const rec = { input, parts, resource, required };

    let auth;
    try {
        auth = await prove(input, calculators.auth, artifacts.authZkey);
    } catch {
        const why = [];
        if (trust < threshold) why.push(`trust ${trust} is below ${threshold}`);
        if (clearance < required) why.push(`clearance ${clearance} is below ${required}`);
        return { ...rec, kind: "device", reason: `no proof exists: ${why.join(" and ") || "the values don't satisfy the circuit"}` };
    }
    parts.auth = auth.witnessMs + auth.proofMs;

    const revId = swap ? SWAP_CREDENTIAL : c.credentialId;
    const t1 = performance.now();
    const rev = await revocationProof(await published, revId, c.credentialSecret);
    if (rev === null) return { ...rec, kind: "device", reason: `credential ${revId} is revoked, so no proof exists` };
    if (!rev.reused) parts.rev = performance.now() - t1;

    const body = {
        resource,
        auth: { proof: auth.proof, public_signals: auth.publicSignals },
        revocation: { proof: rev.result.proof, public_signals: rev.result.publicSignals },
    };
    const t2 = performance.now();
    const res = await fetch("api/verify", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    parts.verify = performance.now() - t2;
    if (!res.ok) return { ...rec, body, kind: "error", reason: `the server answered ${res.status}` };
    const result = await res.json();
    const failAt = result.decision === "allow" ? CHECKS.length : CHECKS.findIndex(c => c[1] === result.reason);
    return { ...rec, body, failAt, kind: result.decision === "allow" ? "allow" : "deny", reason: result.reason ?? "every check passed" };
}

const mine = extra => ({ cred: device.cred, os: device.os, trust: Number($("trust").value), clearance: device.clearance, ...extra });


// ---------- loading ----------

async function download(url) {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`${url} returned ${res.status}`);
    return new Uint8Array(await res.arrayBuffer());
}

async function boot() {
    const status = $("load-status");
    try {
        policy = await (await fetch("api/policy")).json();
        if (!policy.resources) throw new Error("the server's policy has no resource tiers");
        status.textContent = "loading circuits";
        const data = await Promise.all(Object.values(FILES).map(download));
        Object.keys(FILES).forEach((k, i) => { artifacts[k] = { type: "mem", data: data[i] }; });
        calculators.auth = await ZK.buildWitnessCalculator(artifacts.authWasm.data);
        calculators.rev = await ZK.buildWitnessCalculator(artifacts.revWasm.data);
        status.textContent = "warming up";
        await attempt({});
        status.textContent = "ready";
        ready = true;
        document.querySelectorAll("[data-needs-ready]").forEach(b => { b.disabled = false; });
        [...$("docs").children].forEach((li, i) => { li.querySelector(".doc-tier").textContent = CLEARANCE[tierOf(DOCS[i][1])]; });
    } catch (err) {
        status.textContent = `The demo couldn't load: ${err.message}. Reload to try again.`;
        status.classList.add("bad");
    }
}


// ---------- device controls ----------

function pills(container, group, options) {
    $(container).replaceChildren(...options.map(([value, label]) => {
        const b = el("button", "seg-btn", label);
        b.type = "button";
        b.dataset.group = group;
        b.dataset.value = value;
        b.addEventListener("click", () => { device[group] = typeof device[group] === "number" ? Number(value) : value; syncPills(); nudge(); });
        return b;
    }));
}

function syncPills() {
    document.querySelectorAll(".seg-btn[data-group]").forEach(b => {
        const on = String(device[b.dataset.group]) === b.dataset.value;
        b.classList.toggle("on", on);
        b.setAttribute("aria-pressed", String(on));
    });
}

function nudge() {
    /* the device changed: prove again soon instead of waiting for the next beat */
    if (session) { clearTimeout(session.timer); session.gen++; session.timer = setTimeout(beat, 350); }
}


// ---------- the guide line above the screen ----------

let guideAt = 0;
function guide(n) {
    /* 1 turn on, 2 sign in, 3 open a document, 4 make the device unhealthy; 5 means all done */
    if (n <= guideAt) return;
    guideAt = n;
    [...$("guide").children].forEach((li, i) => { li.classList.toggle("past", i + 1 < n || n === 5); li.classList.toggle("now", i + 1 === n && n < 5); });
}
const unhealthy = () => Number($("trust").value) < policy.trust_threshold || device.os !== "approved" || device.cred !== "active";


// ---------- the session ----------

function setApp(state, message) {
    $("app").dataset.state = state;
    $("app-state").textContent = { in: "access granted", blocked: "access paused", checking: "checking", out: "signed out" }[state];
    if (message) $("app-msg").textContent = message;
}

function toggleSession() {
    if (session) {
        clearTimeout(session.timer);
        session = null;
        closeDoc("closed: you signed out");
        $("signin").textContent = "Sign in";
        $("tier-note").textContent = "";
        setApp("out", "Signed out.");
        return;
    }
    session = { timer: null, count: 0, gen: 0 };
    guide(3);
    $("signin").textContent = "Sign out";
    $("beats").replaceChildren();
    setApp("checking", "Proving…");
    beat();
}

async function beat() {
    if (!session) return;
    const gen = session.gen;
    const resource = openDoc === -1 ? LIBRARY : DOCS[openDoc][1];
    const r = await attempt(mine({ resource }));
    if (!session || gen !== session.gen) return;     // the device changed while proving; a newer beat is already scheduled
    session.count++;
    record(r);

    if (r.kind === "allow") {
        setApp("in", `Proven ${session.count} ${session.count > 1 ? "times" : "time"}. No secrets sent.`);
        if (openDoc !== -1) $("docs").children[openDoc].querySelector(".doc-status").textContent = `re-proven ${ms(total(r.parts))}`;
    } else if (openDoc !== -1 && resource !== LIBRARY) {
        // only the open document's resource failed: close it and keep the session going
        closeDoc(r.kind === "device" ? `closed: needs ${CLEARANCE[r.required]}` : "closed: refused");
        session.timer = setTimeout(beat, 300);
        return;
    } else {
        closeDoc("closed");
        setApp("blocked", r.kind === "device" ? `Paused: ${r.reason}.` : `Refused: ${r.reason}.`);
    }
    session.timer = setTimeout(beat, device.beat);
}

function record(r) {
    /* after a request: heartbeat row, tier note, the "each side" panel and the server log */
    last = r;
    r.at = clock();
    const li = el("li", `beat ${r.kind}`);
    li.title = r.reason;
    li.append(el("span", "b-time", clock()),
        el("span", "b-what", { allow: "accepted", deny: "refused", device: "stopped on device", error: "error" }[r.kind]),
        el("span", "b-ms", r.kind === "device" ? "not sent" : ms(total(r.parts))));
    $("beats").prepend(li);
    while ($("beats").children.length > 6) $("beats").lastElementChild.remove();

    $("tier-note").textContent = r.kind === "allow" ? `Proved your role is at least ${CLEARANCE[r.required]}. The server set that, not you.` : "";
    if (r.body) {
        serverLog.unshift(r);
        serverLog.length = Math.min(serverLog.length, 2);   // the latest, plus the one before it for "what changed"
    }
    renderServer();     // runs after the request is timed, so it never touches the proof timings
    if (r.kind !== "allow" && session && unhealthy()) guide(5);    // they broke the device and saw access stop
}


// ---------- documents ----------

function buildDocs() {
    $("docs").replaceChildren(...DOCS.map(([title, resource], i) => {
        const li = el("li");
        li.tabIndex = 0;
        li.setAttribute("role", "button");
        li.append(el("span", "doc-title", title), el("small", "doc-tier", resource), el("span", "doc-status", "sealed"), el("p", "doc-body"));
        li.addEventListener("click", () => toggleDoc(i));
        li.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleDoc(i); } });
        return li;
    }));
}

async function toggleDoc(i) {
    const li = $("docs").children[i];
    const status = li.querySelector(".doc-status");
    if ($("app").dataset.state !== "in") {
        $("app-msg").textContent = session ? "Access paused. Fix the device." : "Sign in first.";
        return replay($("app"), "nope");
    }
    if (openDoc === i) return closeDoc();
    if (li.classList.contains("asking")) return;

    // opening a document is a request for its resource: prove it now
    const [, resource, text] = DOCS[i];
    status.textContent = "proving…";
    li.classList.add("asking");
    const r = await attempt(mine({ resource }));
    li.classList.remove("asking");
    record(r);
    if (r.kind !== "allow") {
        status.textContent = r.kind === "device" ? `needs ${CLEARANCE[r.required]}` : "refused";
        $("app-msg").textContent = r.kind === "device" ? `Needs ${CLEARANCE[r.required]}. Nothing sent.` : `Refused: ${r.reason}.`;
        replay(li, "locked");
        setTimeout(() => { if (openDoc !== i) status.textContent = "sealed"; }, 3200);
        return;
    }
    closeDoc();
    guide(4);
    openDoc = i;
    li.classList.add("is-open");
    li.querySelector(".doc-body").textContent = text;
    status.textContent = `open ${ms(total(r.parts))}`;
    $("app-msg").textContent = "Opened. The heartbeat keeps proving it.";
}

function closeDoc(note) {
    if (openDoc === -1) return;
    const li = $("docs").children[openDoc];
    openDoc = -1;
    li.querySelector(".doc-status").textContent = note ?? "sealed";
    li.classList.remove("is-open");
    if (note) setTimeout(() => { li.querySelector(".doc-status").textContent = "sealed"; }, 2500);
}


// ---------- what each side knows ----------

function serverRows(target, body, prev) {
    // the public values of one request, each with what it means; rows that differ from `prev` are marked
    const pick = b => [["resource", b.resource], ["auth.public_signals[0]", short(b.auth.public_signals[0])], ["auth.public_signals[2]", short(b.auth.public_signals[2])],
        ["revocation.public_signals[1]", short(b.revocation.public_signals[1])], ["proofs", short(b.auth.proof.pi_a[0])]];
    const values = pick(body);
    const before = prev && Object.fromEntries(pick(prev));
    target.replaceChildren(...values.map(([key, value]) => {
        const [name, meaning] = MEANING[key];
        const row = el("div", "srv-row");
        const left = el("div", "srv-k");
        left.append(el("span", "srv-name", name), el("span", "srv-mean", meaning));
        row.append(left, el("span", "srv-v", value));
        if (before) row.classList.add(before[key] === value ? "same" : "changed");
        return row;
    }));
}

// ---------- what the server sees ----------

let view = "server";

function renderServer() {
    /* your last request, from the server's side or from your browser's side */
    const r = last;
    const detail = $("srv-detail");
    if (!r?.input) return detail.replaceChildren(el("p", "srv-empty", "Sign in and your requests show up here."));

    if (view === "browser") {
        const i = r.input;
        const box = el("div", "srv-rows");
        [["credential id", i.credentialId], ["credential secret", i.credentialSecret], ["device fingerprint", i.deviceSecret],
            ["health score", i.trustScore], ["role", CLEARANCE[i.clearanceLevel]]].forEach(([k, v]) => {
            const row = el("div", "srv-row");
            row.append(el("span", "srv-name", k), el("span", "srv-v priv", revealed ? String(v) : "••••••"));
            box.append(row);
        });
        const toggle = el("button", "btn btn-small", revealed ? "Hide values" : "Show values");
        toggle.type = "button";
        toggle.addEventListener("click", () => { revealed = !revealed; renderServer(); });
        return detail.replaceChildren(box, el("p", "srv-note", "Never sent."), toggle);
    }
    if (!r.body) return detail.replaceChildren(el("p", "srv-empty", "Nothing was sent. Your device couldn't make a proof."));
    if (view === "raw") {
        // the real request body, with each long number shortened so it fits
        return detail.replaceChildren(el("pre", "srv-raw", JSON.stringify(r.body, (k, v) => (typeof v === "string" ? short(v) : v), 1)),
            el("p", "srv-when", `${new Blob([JSON.stringify(r.body)]).size.toLocaleString()} bytes`));
    }
    const prev = serverLog[serverLog.indexOf(r) + 1];
    const box = el("div", "srv-rows");
    serverRows(box, r.body, prev?.body);
    detail.replaceChildren(box,
        el("p", "srv-when", prev ? "Highlighted: changed since last request." : `Received ${r.at}`));
}


// ---------- try to break it ----------

function buildAttacks() {
    $("attacks").replaceChildren(...ATTACKS.map(([title, what, opts]) => {
        const b = el("button", "attack");
        b.type = "button";
        b.disabled = true;
        b.dataset.needsReady = "";
        b.append(el("span", "attack-title", title), el("span", "attack-what", what));
        b.addEventListener("click", () => runAttack(opts, b));
        return el("li").appendChild(b).parentNode;
    }));
}

async function runAttack(opts, btn) {
    document.querySelectorAll(".attack").forEach(n => n.classList.toggle("on", n === btn));
    $("attack-out").classList.add("working");
    const r = await attempt(opts);
    record(r);
    const fail = r.kind === "device" ? -1 : r.failAt;
    const checks = el("ol", "checks");
    CHECKS.forEach(([text], i) => {
        const li = el("li", r.kind === "device" ? "skip" : i < fail ? "pass" : i === fail ? "fail" : "skip", String(i + 1));
        li.title = text;
        checks.append(li);
    });
    $("attack-out").classList.remove("working");
    $("attack-out").replaceChildren(
        el("p", `a-verdict ${r.kind === "allow" ? "ok" : "bad"}`,
            r.kind === "allow" ? "You got in. That shouldn't happen." : r.kind === "device" ? "Stopped on device." : `Caught by check ${fail + 1}: ${CHECKS[fail]?.[0] ?? r.reason}.`),
        checks,
        el("p", "a-reason", r.kind === "device" ? `${r.reason[0].toUpperCase()}${r.reason.slice(1)}.` : `Server: ${r.reason}.`));
}


// ---------- how it works ----------

// Every piece of data is a chip; each step says which lane each chip is in, for both models.
const CHIPS = {
    id: ["your ID", "secret", "Your account number. Anyone who sees it knows it's you."],
    secret: ["your secret", "secret", "Like a password. It proves the ID is really yours and never leaves your device."],
    os: ["your system", "secret", "Which version of the operating system your device runs."],
    trust: ["health score 85", "secret", "How safe your device looks right now, out of 100."],
    clear: ["your role: admin", "secret", "How much you're allowed to access."],
    devid: ["device serial", "secret", "A number that identifies your exact device."],
    token: ["login pass", "pass", "A pass from the login system that carries your identity."],
    A: ["sealed ID", "sealed", "Your ID and secret locked into one code. It can be matched, but not opened."],
    B: ["sealed device", "sealed", "Your device's details locked into one code. It can be matched, but not opened."],
    res: ["asking for: admin-console", "public", "What you want to open. The server decides what it needs."],
    tier: ["needs: admin", "public", "The role the server requires for this. The server sets it, not you."],
    root: ["banned-list version", "sealed", "Says which copy of the banned list you checked against."],
    pi: ["proof: rules met", "proof", "Shows you pass every rule without showing any of your details."],
    rho: ["proof: not banned", "proof", "Shows your ID isn't on the banned list without showing your ID."],
    allow: ["access granted", "decision", "The server's answer."],
};
const PERSONAL = new Set(["id", "secret", "os", "trust", "clear", "devid"]);
const ALL_MINE = ["id", "secret", "os", "trust", "clear"];

const STEPS = [
    { name: "Enrol", go: "Enrol",
        old: { device: [...ALL_MINE, "devid"], wire: [], server: ["id", "clear"],
            plain: "You join. The company's login system stores who you are and your role.", tech: "The identity provider keeps your user ID and role. Your device is registered in device management (MDM)." },
        zk:  { device: ALL_MINE, wire: [], server: ["A", "B"],
            plain: "You join. The server keeps two sealed codes instead of your details.", tech: "These are commitments: the sealed ID is a Poseidon hash of your secret and ID, the sealed device is a hash of your device fingerprint. Only the hashes are stored." } },
    { name: "Prepare", go: "Gather device status",
        old: { device: [...ALL_MINE, "devid", "token"], wire: [], server: ["id", "clear"],
            plain: "Your device gathers its status and your login pass, ready to send.", tech: "A posture report plus a bearer token that carries your identity claims." },
        zk:  { device: [...ALL_MINE, "A", "B", "res"], wire: [], server: ["A", "B"],
            plain: "Your device gathers the same details, but only to use them itself.", tech: "They become private inputs to the circuit. The resource you ask for tells the server which role to require." } },
    { name: "Prove", go: "Prove",
        old: { device: [...ALL_MINE, "devid", "token"], wire: [], server: ["id", "clear"],
            plain: "Nothing to prove. The server will read your details and judge them.", tech: "No cryptographic proof. Trust depends on the server seeing the raw values." },
        zk:  { device: [...ALL_MINE, "A", "B", "res", "tier", "pi", "rho"], wire: [], server: ["A", "B"],
            plain: "Your device makes two proofs: one that every rule is met, and one that you're not banned.", tech: "Groth16 proofs on the BN254 curve, about 50 ms. Proof 1: health score at least 70, role high enough, device matches the sealed device, and you know the secret behind the sealed ID. Proof 2: your ID is not on the banned list, using a Merkle tree." } },
    { name: "Send", go: "Send",
        old: { device: ["secret"], wire: ["token", "id", "trust", "clear", "os", "devid"], server: [],
            plain: "Your details travel to the server.", tech: "The token, identity claims and device details go in the request. HTTPS protects them on the way, but the server reads them in plain text." },
        zk:  { device: ALL_MINE, wire: ["res", "A", "B", "tier", "root", "pi", "rho"], server: [],
            plain: "Only the proofs and a few public values travel. Your details stay on your device.", tech: "One request to the verifier: 2 proofs, 6 public values and the resource name, about 1.5 KB." } },
    { name: "Decide", go: "Decide",
        old: { device: ["secret"], wire: [], server: ["token", "id", "trust", "clear", "os", "devid", "allow"],
            plain: "The server reads your details, checks its rules and lets you in.", tech: "The policy engine checks your attributes in plain text." },
        zk:  { device: ALL_MINE, wire: [], server: ["res", "A", "B", "tier", "root", "pi", "rho", "allow"],
            plain: "The server checks the maths and lets you in. It never sees your details.", tech: "Seven checks, about 20 ms: proof 1 is valid, it used the server's own rules, the sealed device is approved, the sealed ID is enrolled, proof 2 is valid, both proofs are about the same ID, and the banned list is the current one." } },
    { name: "Revoke", go: "Check revocation",
        old: { device: ["secret"], wire: [], server: ["token", "id", "trust", "clear", "os", "devid", "allow"],
            plain: "To check you're not banned, the server looks you up by name.", tech: "A revocation lookup by identity, so every check is tied to you." },
        zk:  { device: ALL_MINE, wire: [], server: ["A", "B", "root", "allow"],
            plain: "Your proof already showed you're not banned. The server only checks you used the latest list.", tech: "It compares the banned-list version in proof 2 with the published one. Proof 2 is reused until the list changes." } },
    { name: "Repeat", go: "Repeat",
        old: { device: ["secret"], wire: ["token", "id", "trust", "clear", "os", "devid"], server: ["id", "clear", "allow"],
            plain: "Later the check runs again, often minutes or hours apart, and your details are sent again.", tech: "Checked again when the token refreshes. Your details are sent each time." },
        zk:  { device: ALL_MINE, wire: ["pi", "rho"], server: ["A", "B", "root", "allow"],
            plain: "Here it runs every few seconds, like the demo above. Still nothing personal.", tech: "Proved again every 3 seconds, about 70 ms per request, inside the 100 ms budget." } },
];
let howStep = 0, howQueue = Promise.resolve();

function buildHow() {
    $("how-steps").replaceChildren(...STEPS.map((s, i) => {
        const b = el("button", "how-tab");
        b.type = "button";
        b.setAttribute("aria-label", `Step ${i + 1}: ${s.name}`);
        b.addEventListener("click", () => showHow(i));
        const li = el("li");
        li.append(b);
        return li;
    }));
    document.querySelectorAll(".learned-dots").forEach(d => d.replaceChildren(...Array.from({ length: 6 }, () => el("i"))));
    $("how-prev").addEventListener("click", () => showHow(howStep - 1));
    $("how-go").addEventListener("click", () => { replay($("how-go"), "pressed"); showHow(howStep === STEPS.length - 1 ? 0 : howStep + 1); });
    $("how-explain").addEventListener("click", () => {
        const cap = $("how-caption");
        cap.hidden = !cap.hidden;
        $("how-explain").setAttribute("aria-expanded", String(!cap.hidden));
        $("how-explain").textContent = cap.hidden ? "What's happening?" : "Hide the explanation";
    });
    $("how").addEventListener("keydown", e => {
        if (e.key === "ArrowRight") showHow(howStep + 1);
        if (e.key === "ArrowLeft") showHow(howStep - 1);
    });
    showHow(0);
}

const showHow = i => { howQueue = howQueue.then(() => renderHow(Math.max(0, Math.min(STEPS.length - 1, i)))); };

function chip(id) {
    const [label, kind, tip] = CHIPS[id];
    const n = el("span", `chip k-${kind}`, label);
    n.dataset.id = id;
    n.dataset.tip = tip;
    n.tabIndex = 0;
    return n;
}

async function renderHow(i) {
    howStep = i;
    const models = [...document.querySelectorAll(".model")];
    const before = new Map();
    models.forEach(m => m.querySelectorAll(".chip").forEach(n => before.set(`${m.dataset.mode}:${n.dataset.id}`, n.getBoundingClientRect())));

    // chips that leave: keep them where they are (out of the flow) and fade them while the rest move
    const host = $("how").querySelector(".how-card");
    const hostBox = host.getBoundingClientRect();
    models.forEach(m => {
        const st = STEPS[i][m.dataset.mode];
        const keep = new Set([...st.device, ...st.wire, ...st.server]);
        m.querySelectorAll(".chip").forEach(n => {
            if (keep.has(n.dataset.id)) return;
            const box = n.getBoundingClientRect();
            n.remove();
            if (reduced) return;
            n.classList.add("ghost");
            n.style.left = `${box.left - hostBox.left}px`;
            n.style.top = `${box.top - hostBox.top}px`;
            host.append(n);
            n.animate([{ opacity: 1 }, { opacity: 0, transform: "scale(.94)" }], { duration: 220, easing: "ease-out", fill: "forwards" }).finished.then(() => n.remove());
        });
    });

    for (const m of models) {
        const s = STEPS[i][m.dataset.mode];
        const existing = new Map([...m.querySelectorAll(".chip")].map(n => [n.dataset.id, n]));
        for (const lane of ["device", "wire", "server"]) m.querySelector(`[data-lane="${lane}"] .lane-chips`).replaceChildren(...s[lane].map(id => existing.get(id) ?? chip(id)));
        m.querySelector('[data-lane="wire"]').classList.toggle("busy", s.wire.length > 0);
        const seen = new Set(STEPS.slice(0, i + 1).flatMap(st => st[m.dataset.mode].server).filter(id => PERSONAL.has(id)));
        m.querySelectorAll(".learned-dots i").forEach((d, k) => d.classList.toggle("on", k < seen.size));
        m.querySelector(".learned-n").textContent = String(seen.size);
        m.querySelector(".learned").classList.toggle("bad", seen.size > 0);
    }

    // every chip glides from where it was (FLIP)
    if (!reduced) {
        let k = 0;
        models.forEach(m => m.querySelectorAll(".chip").forEach(n => {
            const old = before.get(`${m.dataset.mode}:${n.dataset.id}`);
            const now = n.getBoundingClientRect();
            const delay = Math.min(k++ * 18, 140);     // a short, capped stagger so the last chip doesn't lag behind
            if (!old) n.animate([{ opacity: 0, transform: "scale(.94)" }, { opacity: 1, transform: "none" }],
                { duration: 320, delay: 180 + delay, easing: "cubic-bezier(.23, 1, .32, 1)", fill: "backwards" });
            else if (Math.abs(old.left - now.left) > 1 || Math.abs(old.top - now.top) > 1) n.animate(
                [{ transform: `translate(${old.left - now.left}px, ${old.top - now.top}px)` }, { transform: "none" }],
                { duration: 520, delay, easing: "cubic-bezier(.65, 0, .35, 1)", fill: "backwards" });
        }));
    }

    for (const mode of ["old", "zk"]) {
        $(`${mode}-plain`).textContent = STEPS[i][mode].plain;
        $(`${mode}-tech`).textContent = STEPS[i][mode].tech;
    }
    document.querySelectorAll(".how-tab").forEach((b, j) => { b.classList.toggle("on", j === i); b.classList.toggle("past", j < i); });
    $("how-count").textContent = `${i + 1} / ${STEPS.length}`;
    $("how-name").textContent = STEPS[i].name;
    $("how-prev").disabled = i === 0;
    $("how-go").textContent = i < STEPS.length - 1 ? STEPS[i + 1].go : "Start over";
}


// ---------- what is this? ----------

function explainer() {
    const screens = [...document.querySelectorAll(".x-screen")], tabs = [...$("x-steps").children];
    let step = 0;
    const go = i => {
        step = Math.max(0, Math.min(screens.length - 1, i));
        screens.forEach((n, j) => n.classList.toggle("on", j === step));
        tabs.forEach((t, j) => { t.classList.toggle("on", j === step); t.classList.toggle("past", j < step); });
        $("x-back").disabled = step === 0;
        $("x-next").textContent = step === screens.length - 1 ? "Try the demo" : "Next";
    };
    tabs.forEach((t, i) => t.addEventListener("click", () => go(i)));
    $("x-back").addEventListener("click", () => go(step - 1));
    $("x-next").addEventListener("click", () => step === screens.length - 1 ? $("console").scrollIntoView() : go(step + 1));
    go(0);

    // 1: a stolen password against a castle, then against badge doors
    let mode = "castle", busy = false;
    const rooms = [...$("x-plan").children];
    const say = text => { $("x-plan-out").textContent = text; };
    const reset = () => {
        rooms.forEach((r, i) => { r.className = i ? "x-room x-door" : "x-room"; r.querySelector(".x-st").textContent = i ? "" : "the gate"; r.querySelector(".x-who")?.remove(); });
        $("x-plan").className = `x-plan ${mode}`;
        say(mode === "castle" ? "One login at the gate. After that, nothing checks again." : "Each system checks who you are, your role and your device, on every request.");
    };
    const put = r => { rooms.forEach(x => x.querySelector(".x-who")?.remove()); r.append(el("i", "x-who")); };
    document.querySelectorAll("#x-mode .seg-btn").forEach(b => b.addEventListener("click", () => {
        if (busy) return;
        mode = b.dataset.m;
        document.querySelectorAll("#x-mode .seg-btn").forEach(x => x.classList.toggle("on", x === b));
        reset();
    }));
    $("x-sneak").addEventListener("click", async () => {
        if (busy) return;
        busy = true;
        reset();
        rooms[0].classList.add("bad");
        rooms[0].querySelector(".x-st").textContent = "logged in with the stolen password";
        put(rooms[0]);
        for (const r of rooms.slice(1)) {
            await new Promise(ok => setTimeout(ok, reduced ? 0 : 450));
            if (mode === "castle") { r.classList.add("bad"); r.querySelector(".x-st").textContent = "breached"; put(r); continue; }
            r.classList.add("held");
            r.querySelector(".x-st").textContent = "device and role checked: stopped";
            rooms.slice(2).forEach(x => { x.querySelector(".x-st").textContent = "locked"; });
            break;
        }
        say(mode === "castle"
            ? "The attacker logged in to the VPN with a stolen password. Inside, every system trusts them, so they reach email, payroll and the servers."
            : "The stolen password got them through the VPN, but each system checks again. The attacker's device fails, so they get no further.");
        busy = false;
    });

    // 2: every check leaves a readable copy behind
    let copies = 0;
    $("x-walk").addEventListener("click", () => {
        if (copies === 3) {
            copies = 0;
            document.querySelectorAll(".x-copy").forEach(c => c.remove());
            $("x-walk").textContent = "Open a door";
        } else {
            const c = el("div", "x-copy");
            c.append(el("small", "", "readable copy"), "Vismay Menon", el("br"), "admin", el("br"), "LT-0442");
            $("x-doors").children[copies++].append(c);
            if (copies === 3) $("x-walk").textContent = "Start over";
        }
        $("x-count").textContent = String(copies);
        $("x-catch-out").textContent = copies === 3 ? "One breach of any of these systems leaks all of it." : "";
    });

    // 3: find the gem through a hole in the sheet; the guard only ever sees the hole
    const gem = { x: 0, y: 0 };
    let seed = 7, found = false;
    const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
    const gemSvg = (x, y, k = 1) => `<g transform="translate(${x} ${y}) scale(${k})" stroke="#c9c6bd" fill="none" stroke-width="1.6"><path d="M0 -9 L8 0 L0 9 L-8 0 Z"/><path d="M-8 0 H8 M0 -9 V9" stroke-width=".8"/></g>`;
    const scene = () => {
        gem.x = 60 + rnd() * 520; gem.y = 50 + rnd() * 260;
        let out = "";
        for (let i = 0; i < 220; i++) {
            const x = 12 + rnd() * 616, y = 12 + rnd() * 336, r = 5 + rnd() * 7, k = rnd();
            if (Math.hypot(x - gem.x, y - gem.y) < 22) continue;
            const st = 'stroke="#5c5a56" fill="none" stroke-width="1.4"';
            out += k < .33 ? `<circle cx="${x}" cy="${y}" r="${r}" ${st}/>`
                : k < .66 ? `<rect x="${x - r}" y="${y - r}" width="${r * 2}" height="${r * 2}" ${st} transform="rotate(${rnd() * 40} ${x} ${y})"/>`
                    : `<path d="M${x} ${y - r} L${x + r} ${y + r} L${x - r} ${y + r} Z" ${st}/>`;
        }
        $("x-scene").innerHTML = out + gemSvg(gem.x, gem.y);
    };
    scene();
    $("x-guard-hole").innerHTML = `<svg width="40" height="40" viewBox="-20 -20 40 40">${gemSvg(0, 0, 1.6)}</svg>`;
    const move = e => {
        const box = $("x-page").getBoundingClientRect();
        const px = Math.max(0, Math.min(box.width, e.clientX - box.left)), py = Math.max(0, Math.min(box.height, e.clientY - box.top));
        $("x-sheet").style.setProperty("--x", `${px}px`);
        $("x-sheet").style.setProperty("--y", `${py}px`);
        found = Math.hypot(px - gem.x / 640 * box.width, py - gem.y / 360 * box.height) < 16;
        $("x-page").classList.toggle("found", found);
        $("x-show").disabled = !found;
        if (found) $("x-hint").textContent = "You found it. Now show the guard.";
    };
    $("x-page").addEventListener("pointerdown", e => { $("x-page").setPointerCapture(e.pointerId); move(e); });
    $("x-page").addEventListener("pointermove", e => { if (e.buttons) move(e); });
    $("x-show").addEventListener("click", () => {
        $("x-guard").classList.add("shown");
        $("x-learned").classList.add("on");
        scene();                    // a new page, so even you can't pass the position on
        found = false;
        $("x-page").classList.remove("found");
        $("x-show").disabled = true;
        $("x-hint").textContent = "The guard saw the gem, so it believes you. The page has been reshuffled. Find it again if you like.";
    });
}


// ---------- landing ----------

function landing() {
    // sections below the demo fade in once, the first time they come into view
    const io = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { e.target.classList.add("seen"); io.unobserve(e.target); } }), { threshold: .2 });
    document.querySelectorAll(".reveal-on-scroll").forEach(n => io.observe(n));
}


// ---------- start ----------

pills("clear-pills", "clearance", [1, 2, 3, 4].map(n => [n, CLEARANCE[n]]));
pills("os-pills", "os", [["approved", "approved"], ["unapproved", "unapproved"]]);
pills("cred-pills", "cred", [["active", "active"], ["revoked", "revoked"], ["unknown", "unregistered"]]);
pills("beat-pills", "beat", [[1000, "1 s"], [3000, "3 s"], [10000, "10 s"]]);
syncPills();
$("trust").addEventListener("input", e => { $("trust-out").textContent = e.target.value; e.target.style.setProperty("--fill", `${e.target.value}%`); });
$("trust").addEventListener("change", nudge);
$("signin").addEventListener("click", toggleSession);
document.querySelectorAll(".tab").forEach(t => t.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(x => x.setAttribute("aria-selected", String(x === t)));
    document.querySelectorAll(".tab-panel").forEach(p => { p.hidden = p.id !== t.getAttribute("aria-controls"); });
}));
$("power").addEventListener("click", () => {
    $("machine").classList.remove("off");
    $("machine").classList.add("on");
    $("power").remove();
    $("dev-btn").disabled = false;
    setApp("out", "Your device starts healthy. Sign in.");
    guide(2);
});
const settings = open => {
    $("settings").hidden = !open;
    $("dev-btn").setAttribute("aria-expanded", String(open));
};
$("dev-btn").addEventListener("click", () => settings($("settings").hidden));
$("dev-done").addEventListener("click", () => settings(false));
document.addEventListener("keydown", e => { if (e.key === "Escape" && !$("settings").hidden) settings(false); });

document.querySelectorAll("#srv-view .seg-btn").forEach(b => b.addEventListener("click", () => {
    view = b.dataset.view;
    document.querySelectorAll("#srv-view .seg-btn").forEach(x => x.classList.toggle("on", x === b));
    renderServer();
}));
document.addEventListener("visibilitychange", () => {
    // pause the heartbeat while the tab is hidden
    if (!session) return;
    clearTimeout(session.timer);
    if (!document.hidden) session.timer = setTimeout(beat, 300);
});
buildDocs();
buildAttacks();
buildHow();
renderServer();
guide(1);
explainer();
landing();
document.querySelectorAll("[data-jump]").forEach(a => a.addEventListener("click", e => {
    // land with the section's heading near the top, not on its empty padding
    e.preventDefault();
    const target = document.querySelector(a.getAttribute("href"));
    const shift = new DOMMatrix(getComputedStyle(target).transform).m42;     // the section may still be sliding in
    const top = target.firstElementChild.getBoundingClientRect().top + scrollY - shift - 32;
    target.classList.add("seen");
    window.scrollTo({ top, behavior: reduced ? "auto" : "smooth" });
}));
boot();