"""Why do the most shared low-scoring packages score low, and what would lift them?

For each ecosystem: the ten low-scoring packages most analysed roots depend on,
with their check scores. Then, over all low-scoring dependency repositories:
if one check went to 10 and nothing else changed, how many would reach 5.0?

Usage:  SNAPSHOT=10000pm python3 analyze_weak.py
"""
import collections
import sys

sys.argv = ["analyze.py", "5", "one-per-repo"]
import analyze as A  # noqa: E402

SHORT = {"Binary-Artifacts": "Bin", "Branch-Protection": "Branch", "CII-Best-Practices": "CII",
         "Code-Review": "Review", "Dangerous-Workflow": "DangWf", "Fuzzing": "Fuzz", "License": "Lic",
         "Maintained": "Maint", "Packaging": "Pack", "Pinned-Dependencies": "Pinned", "SAST": "SAST",
         "Security-Policy": "SecPol", "Signed-Releases": "Signed", "Token-Permissions": "Token"}


def rebuilt(checks, change=None):
    used = {k: v for k, v in checks.items() if v >= 0 and k in A.WEIGHT}
    if change in used:
        used[change] = 10
    return sum(A.WEIGHT[k] * v for k, v in used.items()) / sum(A.WEIGHT[k] for k in used)


for eco in A.ECOSYSTEMS:
    rows = [x for x in A.build(eco) if x[1] is not None and len(x[2]) >= A.MIN_DEPS]
    taken, analysed = set(), []
    for x in rows:
        repo = A.pkg[(eco, x[0]["name"], x[0]["version"])]["repo"]
        if repo not in taken:
            taken.add(repo)
            analysed.append(x)
    reach, repo_of = collections.Counter(), {}
    low_repos = set()
    for r, _, ext in analysed:
        names = set()       # a root can hold two versions of one package: count it once
        for d, p, s in ext:
            if s is not None and s < A.LOW:
                names.add(d["name"])
                repo_of[d["name"]] = p["repo"]
                low_repos.add(p["repo"])
        reach.update(names)
    print(f"\n===== {eco} =====  {len(analysed)} analysed roots, {len(low_repos)} low-scoring dependency repositories")
    cols = list(SHORT)
    print("  the ten most shared, check scores (- = no result)")
    print("  " + "package".ljust(26) + "roots score " + " ".join(SHORT[c][:6].rjust(6) for c in cols))
    for name, n in sorted(reach.items(), key=lambda kv: (-kv[1], kv[0]))[:10]:
        c = A.card[repo_of[name]]
        cells = " ".join((str(c["checks"][k]) if c["checks"].get(k, -1) >= 0 else "-").rjust(6) for k in cols)
        print(f"  {name[:25]:26}{n:5} {c['score']:5.1f} {cells}")

    print("  if one check went to 10, share of the low-scoring repositories that would reach 5.0")
    lifted, weak, seen = collections.Counter(), collections.Counter(), collections.Counter()
    for repo in low_repos:
        checks = A.card[repo]["checks"]
        for k in cols:
            if checks.get(k, -1) >= 0:
                seen[k] += 1
                weak[k] += checks[k] <= 3
                lifted[k] += rebuilt(checks, k) >= A.LOW
    for k in sorted(cols, key=lambda k: -lifted[k]):
        print(f"    {k:24} lifts {A.pct(lifted[k], len(low_repos)):28}  scores 0-3 in {100 * weak[k] / max(1, seen[k]):.0f}%")
