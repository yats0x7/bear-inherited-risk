"""Where do the low-scoring dependencies sit: asked for directly, or further down?

Uses the same analysed roots as analyze.py (one per repository) and the depth
files from cluster/depth.py.

Usage:  SNAPSHOT=10000pm python3 analyze_depth.py 10000 npm cargo
"""
import collections
import gzip
import json
import statistics
import sys

TAG, ECOS = sys.argv[1], sys.argv[2:]
sys.argv = ["analyze.py", "5", "one-per-repo"]
import analyze as A  # noqa: E402


def norm(eco, name):
    return name.lower().replace("_", "-").replace(".", "-") if eco == "pypi" else name


def analysed(eco):
    rows = [x for x in A.build(eco) if x[1] is not None and len(x[2]) >= A.MIN_DEPS]
    taken, kept = set(), []
    for x in rows:
        repo = A.pkg[(eco, x[0]["name"], x[0]["version"])]["repo"]
        if repo not in taken:
            taken.add(repo)
            kept.append(x)
    return kept


for eco in ECOS:
    with gzip.open(f"data/depth-{TAG}/{eco}.jsonl.gz", "rt") as f:
        depth = {r["name"]: {norm(eco, k): v for k, v in r["depth"].items()} for r in map(json.loads, f)}
    rows = analysed(eco)
    all_d, low_d = collections.Counter(), collections.Counter()
    direct_low = only_deep_low = any_low = missing = 0
    well_any = well_only_deep = 0
    for r, root_score, ext in rows:
        dm = depth.get(r["name"], {})
        lows = []
        for d, p, s in ext:
            steps = dm.get(norm(eco, d["name"]))
            if steps is None:
                missing += 1
                continue
            band = min(steps, 5)
            all_d[band] += 1
            if s is not None and s < A.LOW:
                low_d[band] += 1
                lows.append(steps)
        if lows:
            any_low += 1
            direct_low += min(lows) == 1
            only_deep_low += min(lows) > 1
            if root_score >= A.WELL:
                well_any += 1
                well_only_deep += min(lows) > 1
    print(f"\n===== {eco} =====  analysed roots {len(rows)}, dependency links without a depth {missing}")
    print("  steps from root   all dependency links   low-scoring links   share low")
    for b in sorted(all_d):
        label = f"{b}+" if b == 5 else str(b)
        print(f"  {label:>5}             {all_d[b]:>8}               {low_d[b]:>8}            {100 * low_d[b] / all_d[b]:.0f}%")
    tot, low = sum(all_d.values()), sum(low_d.values())
    print(f"  direct links are {100 * all_d[1] / tot:.0f}% of all links and {100 * low_d[1] / low:.0f}% of low-scoring links")
    print(f"  roots with a low-scoring dependency:          {any_low}")
    print(f"    at least one of them asked for directly      {A.pct(direct_low, any_low)}")
    print(f"    all of them further down (never chosen)      {A.pct(only_deep_low, any_low)}")
    print(f"  well-scored roots: all low ones further down   {A.pct(well_only_deep, well_any)}")
