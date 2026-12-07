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
    ["proof uses the current policy", "proof does not use the current access policy"],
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
    "resource": ["resource", "what you asked for"],
    "auth.public_signals[0]": ["commitment A", "sealed credential fingerprint"],
    "auth.public_signals[2]": ["commitment B", "sealed device fingerprint"],
    "revocation.public_signals[1]": ["list root", "which revoked list you used"],
    "proofs": ["two proofs", "random every request"],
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

    const failAt = result.decision === "allow" ? CHECKS.length
        : result.reason === "unknown resource" ? 1
            : CHECKS.findIndex(c => c[1] === result.reason);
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
        setApp("in", `Proven ${session.count}×. No secrets sent.`);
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

    $("tier-note").textContent = r.kind === "allow" ? `Proved clearance ≥ ${r.required}. The server set that, not you.` : "";
    if (r.body) {
        serverLog.unshift(r);
        serverLog.length = Math.min(serverLog.length, 2);   // the latest, plus the one before it for "what changed"
    }
    sent++;
    const fresh = sent - shownAt;
    $("srv-refresh").textContent = fresh > 0 ? `Show latest (${fresh} new)` : "Show latest";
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

let view = "server", sent = 0, shownAt = 0, shown = null;

function renderServer() {
    /* a snapshot of your last request, from the server's side or from your browser's side */
    if (shownAt !== sent) { shown = last; shownAt = sent; }
    $("srv-refresh").textContent = "Show latest";
    const r = shown;
    const detail = $("srv-detail");
    if (!r?.input) {
        $("srv-learned").textContent = "Nothing sent yet.";
        $("srv-learned").className = "srv-learned";
        return detail.replaceChildren(el("p", "srv-empty", "Sign in above, or send a request."));
    }
    $("srv-learned").textContent = r.kind === "allow" ? "It learns: yes."
        : r.kind === "device" ? "It learns nothing. Nothing was sent." : `It learns: no. ${r.reason}.`;
    $("srv-learned").className = `srv-learned ${r.kind === "allow" ? "ok" : "bad"}`;

    if (view === "browser") {
        const i = r.input;
        const box = el("div", "srv-rows");
        [["credential id", i.credentialId], ["credential secret", i.credentialSecret], ["device fingerprint", i.deviceSecret],
            ["trust score", i.trustScore], ["clearance", CLEARANCE[i.clearanceLevel]]].forEach(([k, v]) => {
            const row = el("div", "srv-row");
            row.append(el("span", "srv-name", k), el("span", "srv-v priv", revealed ? String(v) : "••••••"));
            box.append(row);
        });
        const toggle = el("button", "btn btn-small", revealed ? "Hide values" : "Show values");
        toggle.type = "button";
        toggle.addEventListener("click", () => { revealed = !revealed; renderServer(); });
        return detail.replaceChildren(box, el("p", "srv-note", "Never sent."), toggle);
    }
    if (!r.body) return detail.replaceChildren(el("p", "srv-empty", "Nothing was sent."));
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
    id: ["credential id 50", "private", "Your credential number. It identifies you."],
    secret: ["secret ••••", "private", "Proves the credential is yours. It never leaves your device."],
    os: ["OS image", "private", "Which operating system build your device runs."],
    trust: ["trust score 74", "private", "How healthy your device looks right now."],
    clear: ["clearance: admin", "private", "Your access level."],
    devid: ["device id", "private", "A hardware identifier for your device."],
    token: ["session token", "public", "A login token from the identity provider."],
    A: ["commitment A", "public", "A sealed fingerprint of your secret and ID. It can be checked, not reversed."],
    B: ["commitment B", "public", "A sealed fingerprint of your device image."],
    res: ["resource: admin-console", "public", "What you're asking to open. The server uses it to pick the tier."],
    tier: ["tier 3", "public", "The clearance the server requires for this resource."],
    root: ["revoked-list root", "public", "A short fingerprint of the published revoked list."],
    pi: ["policy proof π", "proof", "Shows every rule is met without showing the values."],
    rho: ["revocation proof ρ", "proof", "Shows your ID isn't on the revoked list."],
    allow: ["allow", "decision", "The server's decision."],
};
const PERSONAL = new Set(["id", "secret", "os", "trust", "clear", "devid"]);
const ALL_MINE = ["id", "secret", "os", "trust", "clear"];

const STEPS = [
    { name: "Enrol", go: "Enrol",
        old: { device: [...ALL_MINE, "devid"], wire: [], server: ["id", "clear"],
            plain: "You join. The identity system stores who you are and your role.", tech: "Identity provider record: user id, role claims. Device enrolled in MDM." },
        zk:  { device: ALL_MINE, wire: [], server: ["A", "B"],
            plain: "You join. The server keeps two sealed fingerprints, not your details.", tech: "A = Poseidon(secret, id), B = Poseidon(device fingerprint). Only the commitments are stored." } },
    { name: "Prepare", go: "Gather device status",
        old: { device: [...ALL_MINE, "devid", "token"], wire: [], server: ["id", "clear"],
            plain: "Your device collects its status and your identity, ready to send.", tech: "Posture report + bearer token with identity claims." },
        zk:  { device: [...ALL_MINE, "A", "B", "res"], wire: [], server: ["A", "B"],
            plain: "Your device collects the same status, but only to use it itself.", tech: "Circuit inputs. The resource decides which tier the server will ask for." } },
    { name: "Prove", go: "Prove",
        old: { device: [...ALL_MINE, "devid", "token"], wire: [], server: ["id", "clear"],
            plain: "Nothing to prove. The server will read your details and judge them.", tech: "No cryptographic statement. Trust rests on the server seeing raw attributes." },
        zk:  { device: [...ALL_MINE, "A", "B", "res", "tier", "pi", "rho"], wire: [], server: ["A", "B"],
            plain: "Your device makes a proof that every rule holds, plus one that you're not revoked.", tech: "Groth16 over BN254. π: trust ≥ 70, clearance ≥ tier, device matches B, knows the secret behind A. ρ: Merkle non-membership. ≈ 50 ms." } },
    { name: "Send", go: "Send",
        old: { device: ["secret"], wire: ["token", "id", "trust", "clear", "os", "devid"], server: [],
            plain: "Your details travel to the server.", tech: "Token, claims and posture attributes in the request." },
        zk:  { device: ALL_MINE, wire: ["res", "A", "B", "tier", "root", "pi", "rho"], server: [],
            plain: "Only the proofs and a few public values travel. Your details stay home.", tech: "POST /verify: 2 proofs, 6 public signals and the resource, ≈ 1.5 KB." } },
    { name: "Decide", go: "Decide",
        old: { device: ["secret"], wire: [], server: ["token", "id", "trust", "clear", "os", "devid", "allow"],
            plain: "The server reads your details, checks its rules and lets you in.", tech: "The policy engine evaluates attributes in the clear." },
        zk:  { device: ALL_MINE, wire: [], server: ["res", "A", "B", "tier", "root", "pi", "rho", "allow"],
            plain: "The server checks the maths and lets you in. It never sees your details.", tech: "Seven checks: π valid, threshold and tier match its policy, B approved, A enrolled, ρ valid, same credential in both, current list root. ≈ 20 ms." } },
    { name: "Revoke", go: "Check revocation",
        old: { device: ["secret"], wire: [], server: ["token", "id", "trust", "clear", "os", "devid", "allow"],
            plain: "To check you're not banned, the server looks you up by name.", tech: "Revocation lookup keyed by identity, so every check is linked to you." },
        zk:  { device: ALL_MINE, wire: [], server: ["A", "B", "root", "allow"],
            plain: "Your proof already showed you're not on the list. The server only checks you used the latest one.", tech: "Compares ρ's root with the published root. The proof is reused until the list changes." } },
    { name: "Repeat", go: "Repeat",
        old: { device: ["secret"], wire: ["token", "id", "trust", "clear", "os", "devid"], server: ["id", "clear", "allow"],
            plain: "Later the check runs again, often minutes or hours apart, and your details are sent again.", tech: "Re-evaluated on token refresh; attributes re-sent each time." },
        zk:  { device: ALL_MINE, wire: ["pi", "rho"], server: ["A", "B", "root", "allow"],
            plain: "Here it runs again every few seconds, like the session above. Still nothing personal.", tech: "Re-proved every 3 s, ≈ 70 ms per request, within the 100 ms budget." } },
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
    $("how-go").textContent = i < STEPS.length - 1 ? `${STEPS[i + 1].go} →` : "Start over ↺";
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
    setApp("out", "Set the device, then sign in.");
});

document.querySelectorAll("#srv-view .seg-btn").forEach(b => b.addEventListener("click", () => {
    view = b.dataset.view;
    document.querySelectorAll("#srv-view .seg-btn").forEach(x => x.classList.toggle("on", x === b));
    renderServer();
}));
$("srv-send").addEventListener("click", async () => {
    $("srv-send").disabled = true;
    record(await attempt(mine({ resource: LIBRARY })));
    renderServer();
    $("srv-send").disabled = false;
});
$("srv-refresh").addEventListener("click", () => {
    renderServer();
});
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
landing();
boot();