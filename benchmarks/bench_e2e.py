"""
End-to-end benchmark: times the full request -> decision round trip against the running verifier.

Usage (from the benchmarks folder, verifier running):  py bench_e2e.py <label>
e.g.  py bench_e2e.py worker
"""
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
import requests

from config import Config

VERIFIER_URL = Config.VERIFIER_URL   # 127.0.0.1, not localhost: avoids an IPv6 lookup delay on Windows
ROOT = Path(__file__).parent.parent
HISTORY = Path(__file__).parent / "results" / "history"
RUNS = 100
WARMUP = 5


def load(folder):
    """
    One proof and its public signals from a circuit folder
    """
    proof = json.loads((folder / "proof.json").read_text())
    public_signals = json.loads((folder / "public.json").read_text())
    return {"proof": proof, "public_signals": public_signals}


def describe(values):
    """
    Same summary statistics as analyse.py
    """
    pct = lambda p: round(float(np.percentile(values, p, method="inverted_cdf")), 2)
    return {
        "n": len(values), "median": pct(50), "mean": round(float(values.mean()), 2),
        "sd": round(float(values.std(ddof=1)), 2), "p95": pct(95), "p99": pct(99),
        "min": round(float(values.min()), 2), "max": round(float(values.max()), 2),
    }


label = sys.argv[1] if len(sys.argv) > 1 else "worker"
body = {
    "auth": load(ROOT / "circuits" / "composite_auth"),
    "revocation": load(ROOT / "circuits" / "revocation"),
}
session = requests.Session()   # keeps the connection open, like a real device would


def send():
    """
    One timed request. Stops the benchmark if the decision isn't allow,
    so a broken setup can never be recorded as a result.
    """
    t0 = time.perf_counter()
    r = session.post(VERIFIER_URL, json=body)
    ms = (time.perf_counter() - t0) * 1000
    result = r.json()
    if result.get("decision") != "allow":
        raise SystemExit(f"Expected allow, got {result}. Regenerate valid proofs first.")
    return ms


print(f"Warming up ({label}, {WARMUP} requests)...")
for _ in range(WARMUP):
    send()

print(f"Running {RUNS} timed requests...")
times = np.array([send() for _ in range(RUNS)])

stats = describe(times)
print(f"\nend-to-end ({label}, ms, n={RUNS})")
print(f"  median {stats['median']}  mean {stats['mean']} ± {stats['sd']}  |  "
      f"p95 {stats['p95']}  p99 {stats['p99']}  |  min {stats['min']}  max {stats['max']}")

date = datetime.now(timezone.utc).isoformat()
stamp = date.replace(":", "-").replace(".", "-")
HISTORY.mkdir(parents=True, exist_ok=True)
out = HISTORY / f"e2e_{label}_{stamp}.json"
out.write_text(json.dumps({"label": label, "date": date, "runs": RUNS, "warmup": WARMUP,
                           **stats, "raw": [round(float(x), 3) for x in times]}, indent=2))

print(f"\nSaved {out}")