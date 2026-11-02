// Main config file for .js files


const CIRCUIT_NAME = "composite_auth";
const base = `../circuits/${CIRCUIT_NAME}`;

module.exports = {

    CIRCUIT_NAME,
    INPUT: `${base}/input.json`,
    WASM:  `${base}/${CIRCUIT_NAME}_js/${CIRCUIT_NAME}.wasm`,
    ZKEY:  `${base}/${CIRCUIT_NAME}_0001.zkey`,
};