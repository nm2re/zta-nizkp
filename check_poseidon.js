// Compares poseidon-lite with circomlibjs on values we already know
const { poseidon1, poseidon2 } = require("poseidon-lite");
const { buildPoseidon } = require("circomlibjs");

(async () => {
    const p = await buildPoseidon();
    const old = values => p.F.toString(p(values));

    const cases = [
        { name: "credential commitment", lite: poseidon2([11111n, 50n]), old: old([11111n, 50n]) },
        { name: "device commitment", lite: poseidon1([22222n]), old: old([22222n]) },
        { name: "tree node", lite: poseidon2([40n, 55n]), old: old([40n, 55n]) },
    ];

    for (const c of cases) {
        console.log(`${c.name}: ${c.lite.toString() === c.old ? "MATCH" : "DIFFERENT"}`);
    }
    console.log("expected credential commitment 215721...76236:", poseidon2([11111n, 50n]).toString());
})();