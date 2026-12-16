"""Build site/data.json for the interactive page from one snapshot.

Uses the functions in analyze.py, so the page shows the same numbers as the
result files.  Usage:  python3 site/build.py 10000 pypi npm
"""
import collections
import json
import os
import statistics
import sys

TAG = sys.argv[1]
ECOSYSTEMS = sys.argv[2:] or ["pypi", "npm"]
os.environ["SNAPSHOT"] = TAG
sys.argv = ["analyze.py", "5", "one-per-repo"]
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import analyze as A  # noqa: E402

CHECKS = ["Maintained", "Code-Review", "Branch-Protection", "Security-Policy", "Token-Permissions",
          "Dangerous-Workflow", "Pinned-Dependencies", "Binary-Artifacts", "SAST", "Fuzzing",
          "License", "Signed-Releases", "Packaging", "CII-Best-Practices", "Vulnerabilities",
          "Dependency-Update-Tool", "CI-Tests", "Contributors"]

out = {"snapshot": json.load(open(f"{A.SNAPSHOT}/meta.json")), "checks": CHECKS,
       "well": A.WELL, "low": A.LOW, "min_deps": A.MIN_DEPS, "eco": {}}

for eco in ECOSYSTEMS:
    rows = A.build(eco)
    index, packages = {}, []

    def pid(name, version, p):
        key = (name, version)
        if key not in index:
            card = A.card.get(p["repo"]) if p["repo"] else None
            checks = ""
            if card and card["score"] is not None:
                # one character per check: 0-9, "t" for 10, "-" for not available
                checks = "".join(
                    "-" if card["checks"].get(c, -1) < 0 else ("t" if card["checks"][c] == 10 else str(card["checks"][c]))
                    for c in CHECKS)
            index[key] = len(packages)
            packages.append([name, version, card["score"] if card else None, len(p["vulns"]),
                             (p["repo"] or "").replace("github.com/", ""), checks])
        return index[key]

    roots = []
    for r, s, ext in rows:
        root_pkg = A.pkg[(eco, r["name"], r["version"])]
        roots.append([pid(r["name"], r["version"], root_pkg), r["rank"],
                      [pid(d["name"], d["version"], p) for d, p, _ in ext],
                      r.get("band", "top")])

    # the analysed set, exactly as analyze.py picks it
    scored = [x for x in rows if x[1] is not None]
    analysed, taken = [], set()
    for x in scored:
        if len(x[2]) < A.MIN_DEPS:
            continue
        repo = A.pkg[(eco, x[0]["name"], x[0]["version"])]["repo"]
        if repo not in taken:
            taken.add(repo)
            analysed.append(x)

    def share(group, test):
        k = sum(test(x) for x in group)
        lo, hi = A.wilson(k, len(group))
        return {"k": k, "n": len(group), "lo": lo, "hi": hi}

    well = [x for x in analysed if x[1] >= A.WELL]
    usable = [x for x in analysed if sum(s is not None for _, _, s in x[2]) >= 3]
    xs = [x[1] for x in usable]
    ys = [statistics.median(s for _, _, s in x[2] if s is not None) for x in usable]
    lo, hi = A.spearman_ci(xs, ys)

    reach, info = collections.defaultdict(set), {}
    for r, _, ext in analysed:
        for d, p, s in ext:
            if (s is not None and s < A.LOW) or p["vulns"]:
                reach[d["name"]].add(r["name"])
                info[d["name"]] = (index[(d["name"], d["version"])], s, len(p["vulns"]))
    ranked = sorted(reach.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    top10 = set().union(*(rs for _, rs in ranked[:10])) if ranked else set()

    repos = set()
    for r, _, ext in analysed:
        repos.add(A.pkg[(eco, r["name"], r["version"])]["repo"])
        repos.update(p["repo"] for _, p, _ in ext if p["repo"])
    scored_repos = [A.card[x] for x in repos if x and A.card[x]["score"] is not None]

    # the low-scoring dependency repositories, and which single check at 10 lifts them to 5.0
    low_repos = {p["repo"] for r, _, ext in analysed for _, p, s in ext
                 if p["repo"] and s is not None and s < A.LOW}

    def rebuilt(checks, change):
        used = {k: v for k, v in checks.items() if v >= 0 and k in A.WEIGHT}
        if change in used:
            used[change] = 10
        return sum(A.WEIGHT[k] * v for k, v in used.items()) / sum(A.WEIGHT[k] for k in used) if used else 0

    lift = collections.Counter()
    for repo in low_repos:
        checks = A.card[repo]["checks"]
        for c in A.WEIGHT:
            if checks.get(c, -1) >= 0 and rebuilt(checks, c) >= A.LOW:
                lift[c] += 1
    fails, seen = collections.Counter(), collections.Counter()
    for c in scored_repos:
        for name, s in c["checks"].items():
            if s >= 0:
                seen[name] += 1
                fails[name] += s <= 3

    out["eco"][eco] = {
        "sampled": sum(r["eco"] == eco for r in A.roots),
        "resolved": len(rows),
        "scored_roots": len(scored),
        "analysed": len(analysed),
        "packages": packages,
        "roots": roots,
        "low_any": share(analysed, lambda x: A.has_low(x, A.LOW)),
        "low_any_well": share(well, lambda x: A.has_low(x, A.LOW)),
        "vuln_any": share(analysed, lambda x: any(p["vulns"] for _, p, _ in x[2])),
        "unscored_any": share(analysed, lambda x: any(s is None for _, _, s in x[2])),
        "top10_reach": share(analysed, lambda x: x[0]["name"] in top10),
        "spearman": {"r": A.spearman(xs, ys), "lo": lo, "hi": hi, "n": len(usable)},
        "scatter": [[x[1], y, index[(x[0]["name"], x[0]["version"])]] for x, y in zip(usable, ys)],
        "weak": [[info[name][0], len(rs)] for name, rs in ranked[:25]],
        "low_repos": len(low_repos),
        "lift": sorted(([c, n] for c, n in lift.items()), key=lambda cn: -cn[1])[:8],
        "checks": sorted(([name, fails[name], seen[name]] for name in seen if seen[name] >= 100),
                         key=lambda c: (-c[1] / c[2], c[0])),
    }
    print(eco, "packages", len(packages), "roots", len(roots), "analysed", len(analysed))

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data.json"), "w") as f:
    json.dump(out, f, separators=(",", ":"))
