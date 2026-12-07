"""
Copies ONLY the files the browser needs to generate proofs into web/artifacts.
Never copies inputs, witnesses, policy or verification keys.
Run again after rebuilding a circuit.
"""
import shutil
from pathlib import Path

ROOT = Path(__file__).parent
OUT = ROOT / "web"

FILES = {
    "circuits/composite_auth/composite_auth_js/composite_auth.wasm": "artifacts/composite_auth.wasm",
    "circuits/composite_auth/composite_auth_0001.zkey": "artifacts/composite_auth.zkey",
    "circuits/revocation/merkle_nonmembership_js/merkle_nonmembership.wasm": "artifacts/revocation.wasm",
    "circuits/revocation/merkle_nonmembership_0001.zkey": "artifacts/revocation.zkey",
    "node_modules/snarkjs/build/snarkjs.min.js": "vendor/snarkjs.min.js",
}

for src, dst in FILES.items():
    target = OUT / dst
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / src, target)
    print(f"published {dst} ({target.stat().st_size / 1024:.0f} KB)")