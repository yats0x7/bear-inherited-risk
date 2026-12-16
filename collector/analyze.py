"""Analyse data/snapshot and print the numbers for the three questions.

Definitions (fixed in LOG.md entries 4 and 7, before looking at results):
  external dep       dependency whose repository differs from the root's
  analysed root      resolved, has a Scorecard result, >= MIN_DEPS external deps
  well-scored root   main: score >= 7.0      second: top quarter of roots in its ecosystem
  low-scoring        main: score <  5.0      second: bottom quarter of scored repos in its ecosystem
  failing check      check score 0-3 (-1 means "could not tell" and is left out)
Every percentage comes with a 95% Wilson interval.

Usage:  python3 analyze.py [MIN_DEPS] [one-per-repo] [fresh-only] [no-vulns-check]
The snapshot is data/snapshot-2000 unless SNAPSHOT=<N> is set.
"""
import collections
import datetime
import gzip
import json
import math
import os
import random
import statistics
import sys

WELL, LOW = 7.0, 5.0
SNAPSHOT = "data/snapshot-" + os.environ.get("SNAPSHOT", "2000")
MIN_DEPS = int(sys.argv[1]) if len(sys.argv) > 1 else 5
# "one-per-repo": keep only the most downloaded root of each repository, because
# packages from one repository share a score and are not independent.
ONE_PER_REPO = "one-per-repo" in sys.argv
ECO_ORDER = ("pypi", "npm", "cargo", "rubygems", "go")


def load(name):
    path = f"{SNAPSHOT}/{name}"
    opener = gzip.open if os.path.exists(path + ".gz") else open
    with opener(path + ".gz" if opener is gzip.open else path, "rt") as f:
        return [json.loads(line) for line in f]


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    centre = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (centre - half) / (1 + z * z / n)), min(1.0, (centre + half) / (1 + z * z / n))


def pct(k, n):
    if n == 0:
        return "0/0"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.0f}% [{100 * lo:.0f}-{100 * hi:.0f}]"


def quartile(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(q * len(values)))]


def ranks(values):
    order = sorted(range(len(values)), key=lambda i: values[i])
    out, i = [0.0] * len(values), 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            out[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return out


def spearman(xs, ys):
    rx, ry = ranks(xs), ranks(ys)
    mx, my = statistics.mean(rx), statistics.mean(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    return num / den if den else 0.0


def spearman_ci(xs, ys, rounds=2000):
    rng = random.Random(1)
    n, out = len(xs), []
    for _ in range(rounds):
        idx = [rng.randrange(n) for _ in range(n)]
        out.append(spearman([xs[i] for i in idx], [ys[i] for i in idx]))
    out.sort()
    return out[int(0.025 * rounds)], out[int(0.975 * rounds)]


roots = load("roots.jsonl")
# whichever of the known ecosystems this snapshot actually contains, in a fixed order
present = {r["eco"] for r in roots}
ECOSYSTEMS = tuple(e for e in ECO_ORDER if e in present)
pkg = {(p["eco"], p["name"], p["version"]): p for p in load("packages.jsonl")}
card = {r["repo"]: r for r in load("repos.jsonl")}
# "fresh-only": treat a Scorecard result older than 90 days as missing.
if "fresh-only" in sys.argv:
    newest = max(r["date"][:10] for r in card.values() if r["date"])
    y, m, d = map(int, newest.split("-"))
    cutoff = (datetime.date(y, m, d) - datetime.timedelta(days=90)).isoformat()
    for r in card.values():
        if r["date"] and r["date"][:10] < cutoff:
            r["score"], r["checks"] = None, {}

# "no-vulns-check": recompute every score without the Vulnerabilities check, to
# see if the findings only reflect open vulnerabilities in the repositories.
# Scorecard's score is the weighted mean of the checks that gave a result.
WEIGHT = {"Dangerous-Workflow": 10,
          "Binary-Artifacts": 7.5, "Branch-Protection": 7.5, "Code-Review": 7.5,
          "Dependency-Update-Tool": 7.5, "Maintained": 7.5, "Signed-Releases": 7.5,
          "Token-Permissions": 7.5, "Vulnerabilities": 7.5,
          "Fuzzing": 5, "Packaging": 5, "Pinned-Dependencies": 5, "SAST": 5, "Security-Policy": 5,
          "CI-Tests": 2.5, "CII-Best-Practices": 2.5, "Contributors": 2.5, "License": 2.5}
if "no-vulns-check" in sys.argv:
    for r in card.values():
        used = {k: v for k, v in r["checks"].items() if v >= 0 and k in WEIGHT and k != "Vulnerabilities"}
        if r["score"] is not None and used:
            r["score"] = round(sum(WEIGHT[k] * v for k, v in used.items()) / sum(WEIGHT[k] for k in used), 1)


def score(repo):
    return card[repo]["score"] if repo and repo in card else None


def build(eco):
    """One row per resolved root: (root, root score, [(dep, package, dep score)])."""
    rows = []
    for r in sorted(roots, key=lambda r: r["rank"]):
        if r["eco"] != eco or r["error"]:
            continue
        root_repo = pkg[(eco, r["name"], r["version"])]["repo"]
        ext = []
        for d in r["deps"]:
            p = pkg[(eco, d["name"], d["version"])]
            if p["repo"] and p["repo"] == root_repo:
                continue
            ext.append((d, p, score(p["repo"])))
        rows.append((r, score(root_repo), ext))
    return rows


def has_low(row, line):
    return any(s is not None and s < line for _, _, s in row[2])


def report(eco):
    sampled = sum(r["eco"] == eco for r in roots)
    rows = build(eco)
    scored = [x for x in rows if x[1] is not None]
    analysed = [x for x in scored if len(x[2]) >= MIN_DEPS]
    if ONE_PER_REPO:
        # rows are in download order, so this keeps the most downloaded
        # qualifying root of each repository
        taken, kept = set(), []
        for x in analysed:
            repo = pkg[(eco, x[0]["name"], x[0]["version"])]["repo"]
            if repo not in taken:
                taken.add(repo)
                kept.append(x)
        print(f"  one root per repository: {len(analysed)} roots -> {len(kept)}")
        analysed = kept

    print(f"\n===== {eco} =====")
    print("coverage")
    print(f"  resolved dependency graph         {pct(len(rows), sampled)}")
    print(f"  ... and root has a Scorecard      {pct(len(scored), len(rows))}")
    for k in (1, 5, 10):
        print(f"  ... and >= {k:2} external deps        {sum(len(x[2]) >= k for x in scored)}")
    links = [e for x in analysed for e in x[2]]
    print(f"  dependency links with a Scorecard {pct(sum(s is not None for _, _, s in links), len(links))}")
    print(f"  analysed roots (>= {MIN_DEPS} deps)        {len(analysed)}")
    if not analysed:
        return
    n_deps = [len(x[2]) for x in analysed]
    print(f"  external deps per analysed root   median {statistics.median(n_deps):.0f}, max {max(n_deps)}")

    # repositories that appear anywhere in the analysed trees
    repos = set()
    for r, _, ext in analysed:
        repos.add(pkg[(eco, r["name"], r["version"])]["repo"])
        repos.update(p["repo"] for _, p, _ in ext if p["repo"])
    scored_repos = [card[x] for x in repos if x and card[x]["score"] is not None]

    print("Q1 failing checks, share of scored repositories")
    fails, seen = collections.Counter(), collections.Counter()
    for c in scored_repos:
        for name, s in c["checks"].items():
            if s >= 0:
                seen[name] += 1
                fails[name] += s <= 3
    for name in sorted(seen, key=lambda n: (-fails[n] / seen[n], n)):
        print(f"  {name:24} {pct(fails[name], seen[name])}")

    print("Q2 hidden dependency risk")
    root_scores = [x[1] for x in analysed]
    dep_scores = [s for x in analysed for _, _, s in x[2] if s is not None]
    print(f"  root score median {statistics.median(root_scores):.1f};  "
          f"dependency score median {statistics.median(dep_scores):.1f}")
    well_q = quartile(root_scores, 0.75)
    low_q = quartile([c["score"] for c in scored_repos], 0.25)
    groups = (
        (f"main: well-scored >= {WELL}, low < {LOW}", [x for x in analysed if x[1] >= WELL], LOW),
        (f"second: well-scored >= {well_q:.1f} (top quarter), low < {low_q:.1f} (bottom quarter)",
         [x for x in analysed if x[1] >= well_q], low_q),
        (f"all analysed roots, low < {LOW}", analysed, LOW),
    )
    for label, group, line in groups:
        print(f"  {label}")
        print(f"    roots in group                              {len(group)}")
        print(f"    >= 1 low-scoring dependency                 {pct(sum(has_low(x, line) for x in group), len(group))}")
        print(f"    >= 1 dependency with a known vulnerability  {pct(sum(any(p['vulns'] for _, p, _ in x[2]) for x in group), len(group))}")
        print(f"    >= 1 dependency with no Scorecard result    {pct(sum(any(s is None for _, _, s in x[2]) for x in group), len(group))}")
        shares = [sum(s is not None and s < line for _, _, s in x[2]) / len(x[2]) for x in group]
        if shares:
            print(f"    share of a root's deps that are low-scoring median {100 * statistics.median(shares):.0f}%")
    gaps = [x[1] - min(s for _, _, s in x[2] if s is not None)
            for x in analysed if any(s is not None for _, _, s in x[2])]
    print(f"  root score minus weakest scored dependency: median {statistics.median(gaps):.1f}, "
          f"root is higher in {pct(sum(g > 0 for g in gaps), len(gaps))}")

    # Does a good root score say anything about the dependencies?
    # "At least one low dependency" grows with tree size by itself, so also
    # compare with chance and look at the share of low dependencies.
    base = sum(c["score"] < LOW for c in scored_repos) / len(scored_repos)
    expected = statistics.mean(1 - (1 - base) ** sum(s is not None for _, _, s in x[2]) for x in analysed)
    observed = sum(has_low(x, LOW) for x in analysed) / len(analysed)
    print(f"  share of scored repos below {LOW} in this ecosystem: {100 * base:.0f}%")
    print(f"  >= 1 low dependency: observed {100 * observed:.0f}%, "
          f"expected {100 * expected:.0f}% if dependencies were drawn at random")
    usable = [x for x in analysed if sum(s is not None for _, _, s in x[2]) >= 3]
    xs = [x[1] for x in usable]
    ys = [statistics.median(s for _, _, s in x[2] if s is not None) for x in usable]
    if len(usable) >= 10:
        lo, hi = spearman_ci(xs, ys)
        print(f"  root score vs median dependency score: Spearman {spearman(xs, ys):.2f} "
              f"[{lo:.2f} to {hi:.2f}], n={len(usable)}")
    well = [x for x in analysed if x[1] >= WELL]
    rest = [x for x in analysed if x[1] < WELL]
    for label, group in (("well-scored roots", well), ("other roots", rest)):
        shares = [sum(s is not None and s < LOW for _, _, s in x[2]) / len(x[2]) for x in group]
        if shares:
            print(f"  share of low-scoring deps, {label:18} mean {100 * statistics.mean(shares):.0f}%  (n={len(group)})")

    print("Q3 shared weak points")
    reach = collections.defaultdict(set)
    info = {}
    for r, _, ext in analysed:
        for d, p, s in ext:
            if (s is not None and s < LOW) or p["vulns"]:
                reach[d["name"]].add(r["name"])
                info[d["name"]] = (s, bool(p["vulns"]))
    affected = set().union(*reach.values()) if reach else set()
    ranked = sorted(reach.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    print(f"  weak packages (score < {LOW} or known vulnerability): {len(reach)}")
    print(f"  analysed roots depending on at least one: {pct(len(affected), len(analysed))}")
    for k in (1, 5, 10, 20):
        covered = set().union(*(rs for _, rs in ranked[:k])) if ranked else set()
        print(f"  top {k:2} weak packages reach {pct(len(covered), len(analysed))} of analysed roots")
    for name, rs in ranked[:10]:
        s, v = info[name]
        print(f"    {name:30} {len(rs):4} roots   score {'none' if s is None else format(s, '.1f')}"
              f"{'   has known vulnerability' if v else ''}")


if __name__ == "__main__":
    with open(f"{SNAPSHOT}/meta.json") as f:
        print("snapshot:", json.load(f))
    print("minimum external dependencies per analysed root:", MIN_DEPS,
          "| one root per repository" if ONE_PER_REPO else "")
    for eco in ECOSYSTEMS:
        report(eco)
