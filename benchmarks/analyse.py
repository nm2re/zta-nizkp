"""
Combines all benchmark and its sessions into one FINAL statistics and its significance test

Used from the benchmarks folder ---> py analyse.py
"""
import json
from pathlib import Path
import numpy as np
from scipy import stats
import argparse
from datetime import datetime, timezone

# To prevent extreme anomalies while testing and skewing all the results
VERIFY_MARGIN = 1.2   # exclude runs whose verify median is >20% above that circuit's normal


HISTORY = Path(__file__).parent / "results" / "history"
SUMMARY_FILE = Path(__file__).parent / "results" / "summary.json"

# Full auth constants
TODAY = datetime.now(timezone.utc).date().isoformat()

parser = argparse.ArgumentParser(description="Pooled benchmark runs from one session")
parser.add_argument("--since", default=TODAY)
parser.add_argument("--auth-since", default=TODAY)

AUTH_SESSION_START = "2026-12-09"
AUTH_STAGES = ["witness", "proof", "request", "total"]

# Only use runs from the controlled session -----> CPU must be at high performance here
SESSION_START = "2026-12-09"
CIRCUITS = ["threshold", "poseidon", "composite", "revocation"]
STAGES = ["witness", "proof", "verify", "total"]
VARIANTS = ["standard", "fast-witness"]
BUDGET_MS = 100


EXCLUDED = []



def verify_baselines(circuit):
    """
    Normal verification time for one circuit
    """
    p50s = []

    for f in HISTORY.glob(f"{circuit}_*.json"):
        data = json.loads(f.read_text())
        if data["circuit"] == circuit and data["date"] >= SESSION_START:
            p50s.append(data["verify"]["p50"])
    return float(np.median(p50s))



def load_authorization_runs():
    """
    Every combined authorization benchmark file from its session
    """

    runs = []
    for f in sorted(HISTORY.glob("authorization_*.json")):
        data = json.loads(f.read_text())
        if data["date"] >= AUTH_SESSION_START:
            runs.append(data)

    return runs

def load_runs(circuit, variant):
    """
    Every result file for one circuit and variant from the controlled session

    Runs whose verification median shows machine throttling are excluded and listed
    """
    limit = verify_baselines(circuit) * VERIFY_MARGIN
    runs = []

    for f in sorted(HISTORY.glob(f"{circuit}_*.json")):
        data = json.loads(f.read_text())
        if (data["circuit"] != circuit
                or data.get("variant", "standard") != variant   # older files have no variant field
                or data["date"] < SESSION_START):
            continue
        if data["verify"]["p50"] > limit:
            EXCLUDED.append(f"{f.name} (verify p50 {data['verify']['p50']} ms > limit {limit:.2f} ms)")
            continue
        runs.append(data)


    return runs


def stage_values(run, stage):
    """
    Raw timings for one stage of one run.

    'total' = witness + proof + verify, per run.
    """
    if stage == "total":
        return np.array(run["witness"]["raw"]) + np.array(run["proof"]["raw"]) + np.array(run["verify"]["raw"])
    return np.array(run[stage]["raw"])



def describe(values):
    """
    Summary statistics for one set of timings
    """
    pct = lambda p: float(np.percentile(values, p, method="inverted_cdf"))
    return {
        "n": int(len(values)),
        "median": round(pct(50), 2),
        "mean": round(float(values.mean()), 2),
        "sd": round(float(values.std(ddof=1)), 2),
        "p95": round(pct(95), 2),
        "p99": round(pct(99), 2),
    }


def within_budget(values):
    """
    Percentage of runs that finished under the latency budget
    """
    return round(float((values < BUDGET_MS).mean() * 100), 1)

# some funny statistics stuff
def mann_whitney(a, b):
    """
    Compares two sets of timings.

    prob_a_slower = chance a run from 'a' is slower than a run from 'b' (size of the difference)
    """
    u, p = stats.mannwhitneyu(a, b, alternative="two-sided")
    return {"U": float(u), "p": float(p), "prob_a_slower": round(float(u / (len(a) * len(b))), 4)}


# Load and summarise every circuit for both variants
summary = {}
pooled = {}

for variant in VARIANTS:
    summary[variant] = {}
    for c in CIRCUITS:
        runs = load_runs(c, variant)
        if not runs:
            continue   # skip circuits that were not run for this variant

        summary[variant][c] = {
            "runs": len(runs),
            "node": runs[0]["node"],
            "calculator_load_ms": [r.get("calculator_load_ms") for r in runs],
        }
        for s in STAGES:
            per_run = [stage_values(r, s) for r in runs]
            pooled[(variant, c, s)] = np.concatenate(per_run)
            summary[variant][c][s] = describe(pooled[(variant, c, s)])
            summary[variant][c][s]["set_medians"] = [describe(v)["median"] for v in per_run]

        summary[variant][c]["total_within_budget_pct"] = within_budget(pooled[(variant, c, "total")])


# Print one table per stage, for each variant
for variant in VARIANTS:
    print(f"\n#################### {variant.upper()} ####################")


    for s in STAGES:
        print(f"\n{s.upper()} (ms)")
        print(f"  {'circuit':<11}{'n':>5}{'median':>9}{'mean':>9}{'sd':>8}{'p95':>9}{'p99':>9}   set medians")
        for c, d in summary[variant].items():
            row = d[s]
            print(f"  {c:<11}{row['n']:>5}{row['median']:>9}{row['mean']:>9}{row['sd']:>8}"
                  f"{row['p95']:>9}{row['p99']:>9}   {row['set_medians']}")


# Latency budget for the composite circuit
print("\nComposite runs within the 100 ms budget:")
budget = {}


for variant in VARIANTS:
    w, p, v = (pooled[(variant, "composite", s)] for s in ("witness", "proof", "verify"))
    budget[variant] = {
        "proof": within_budget(p),
        "proof_plus_verify": within_budget(p + v),
        "witness_proof_verify": within_budget(w + p + v),
    }

    print(f"  {variant}:")
    for k, x in budget[variant].items():
        print(f"    {k:<22} {x:5.1f}%")


summary["composite_within_budget_pct"] = budget


# Combined authorization
auth_runs = load_authorization_runs()


if auth_runs:
    summary["authorization"] = {"runs": len(auth_runs)}
    print(f"\n#################### AUTHORIZATION (end to end) ####################")
    print(f"  {'stage':<10}{'n':>5}{'median':>9}{'mean':>9}{'sd':>8}{'p95':>9}{'p99':>9}   set medians")


    for s in AUTH_STAGES:
        per_run = [np.array(r[s]["raw"]) for r in auth_runs]
        values = np.concatenate(per_run)
        row = describe(values)
        row["set_medians"] = [describe(v)["median"] for v in per_run]
        summary["authorization"][s] = row
        print(f"  {s:<10}{row['n']:>5}{row['median']:>9}{row['mean']:>9}{row['sd']:>8}"
              f"{row['p95']:>9}{row['p99']:>9}   {row['set_medians']}")


    total = np.concatenate([np.array(r["total"]["raw"]) for r in auth_runs])
    summary["authorization"]["within_budget_pct"] = within_budget(total)
    summary["authorization"]["within_budget_per_run"] = [r["within_budget_pct"] for r in auth_runs]

    print(f"  within {BUDGET_MS} ms: {within_budget(total)}% overall, per run {summary['authorization']['within_budget_per_run']}")

# Significance tests

h, p_kw = stats.kruskal(*[pooled[("standard", c, "proof")] for c in CIRCUITS])


comp_vs_rev = mann_whitney(pooled[("standard", "composite", "proof")],
                           pooled[("standard", "revocation", "proof")])


fast_vs_std = mann_whitney(pooled[("fast-witness", "composite", "total")],
                           pooled[("standard", "composite", "total")])

summary["tests"] = {
    "kruskal_wallis_proof_all_circuits": {"H": round(float(h), 2), "p": float(p_kw)},
    "composite_vs_revocation_proof": comp_vs_rev,
    "composite_total_fast_vs_standard": fast_vs_std,
}

# again some funny statistics

print(f"\nKruskal-Wallis (proof time, all circuits):        H = {h:.2f}, p = {p_kw:.3g}")
print(f"Mann-Whitney (composite vs revocation proof):     U = {comp_vs_rev['U']:.0f}, "
      f"p = {comp_vs_rev['p']:.3g}, P(composite slower) = {comp_vs_rev['prob_a_slower']}")
print(f"Mann-Whitney (composite total, fast vs standard): U = {fast_vs_std['U']:.0f}, "
      f"p = {fast_vs_std['p']:.3g}, P(fast slower) = {fast_vs_std['prob_a_slower']}")

print(f"\nExcluded {len(EXCLUDED)} throttled runs (verify p50 > {VERIFY_MARGIN}x circuit median):")

for e in EXCLUDED:
    print(f"  {e}")
summary["excluded_runs"] = EXCLUDED

SUMMARY_FILE.write_text(json.dumps(summary, indent=2))
print(f"\nSaved {SUMMARY_FILE}")
