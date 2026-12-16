"""Write data/baseline.json: how popular projects look, for check.py to compare with.

For every analysed root: the share of its scored dependencies that score below 5.0.
Usage:  SNAPSHOT=10000pm python3 baseline.py
"""
import json
import sys

sys.argv = ["analyze.py", "5", "one-per-repo"]
import analyze as A  # noqa: E402

out = {"snapshot": A.SNAPSHOT, "low": A.LOW, "ecosystems": {}}
for eco in A.ECOSYSTEMS:
    taken, shares = set(), []
    for r, root_score, ext in A.build(eco):
        repo = A.pkg[(eco, r["name"], r["version"])]["repo"]
        scores = [s for _, _, s in ext if s is not None]
        if root_score is None or len(ext) < A.MIN_DEPS or repo in taken or not scores:
            continue
        taken.add(repo)
        shares.append(round(sum(s < A.LOW for s in scores) / len(scores), 3))
    out["ecosystems"][eco] = {"roots": len(shares), "low_share_sorted": sorted(shares)}
    print(eco, len(shares), "median share", sorted(shares)[len(shares) // 2])
with open("data/baseline.json", "w") as f:
    json.dump(out, f)
