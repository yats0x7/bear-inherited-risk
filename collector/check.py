"""Scorecard status of everything in a lock file.

Give it the lock file of your project and it lists what you depend on, the
OpenSSF Scorecard score of each dependency's repository, known vulnerabilities
(OSV), and which dependencies have no score at all.

Usage:  python3 check.py path/to/package-lock.json
        python3 check.py path/to/Cargo.lock
        python3 check.py path/to/requirements.txt      (pinned, name==version)
        add --json for machine-readable output

Nothing is installed and no code from the packages is run. It only reads the
lock file and asks deps.dev, api.scorecard.dev and osv.dev.
"""
import bisect
import json
import os
import re
import statistics
import sys

args = [a for a in sys.argv[1:] if not a.startswith("--")]
AS_JSON = "--json" in sys.argv
sys.argv = sys.argv[:1]
from collect import osv, pmap, scorecard  # noqa: E402
from enrich import source_repo            # noqa: E402

LOW, WELL = 5.0, 7.0
BASELINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "baseline.json")


def read_lock(path):
    base = os.path.basename(path)
    if base == "package-lock.json":
        with open(path) as f:
            packages = json.load(f).get("packages", {})
        found = {(p.get("name") or key.rsplit("node_modules/", 1)[1], p["version"])
                 for key, p in packages.items() if key and "version" in p and not p.get("link")}
        return "npm", sorted(found)
    if base == "Cargo.lock":
        import tomllib      # Python 3.11+
        with open(path, "rb") as f:
            packages = tomllib.load(f).get("package", [])
        return "cargo", sorted({(p["name"], p["version"]) for p in packages if p.get("source")})
    found = set()
    with open(path) as f:
        for line in f:
            line = line.split("#")[0].split(";")[0].strip()
            if "==" in line:
                name, version = line.split("==", 1)
                found.add((re.sub(r"[-_.]+", "-", name.split("[")[0].strip()).lower(), version.split()[0]))
    return "pypi", sorted(found)


def main():
    eco, packages = read_lock(args[0])
    keys = [(eco, n, v) for n, v in packages]
    repos = pmap(source_repo, keys)
    cards = dict(zip(sorted(set(filter(None, repos))), pmap(scorecard, sorted(set(filter(None, repos))))))
    vulns = osv(keys)
    rows = []
    for key, repo in zip(keys, repos):
        card = cards.get(repo) or {"score": None, "checks": {}}
        rows.append({"name": key[1], "version": key[2], "repo": repo, "score": card["score"],
                     "weak_checks": sorted(c for c, s in card["checks"].items() if 0 <= s <= 3),
                     "vulnerabilities": vulns.get(key) or []})
    scored = [r for r in rows if r["score"] is not None]
    low = sorted((r for r in scored if r["score"] < LOW), key=lambda r: r["score"])
    summary = {"ecosystem": eco, "packages": len(rows), "with_score": len(scored),
               "without_score": len(rows) - len(scored), "low_scoring": len(low),
               "with_known_vulnerability": sum(bool(r["vulnerabilities"]) for r in rows),
               "median_score": statistics.median(r["score"] for r in scored) if scored else None}
    if AS_JSON:
        print(json.dumps({"summary": summary, "packages": rows}, indent=1))
        return
    print(f"{args[0]}: {len(rows)} {eco} packages")
    print(f"  with a Scorecard result     {len(scored)}"
          + (f"   (median score {summary['median_score']:.1f})" if scored else ""))
    print(f"  scoring below {LOW}           {len(low)}")
    print(f"  with no Scorecard result    {summary['without_score']}   (unknown, not the same as bad)")
    print(f"  with a known vulnerability  {summary['with_known_vulnerability']}")
    if scored and os.path.exists(BASELINE):
        with open(BASELINE) as f:
            base = json.load(f)["ecosystems"].get(eco)
        if base:
            share = len(low) / len(scored)
            below = bisect.bisect_left(base["low_share_sorted"], share) / base["roots"]
            print(f"\n  {100 * share:.0f}% of your scored dependencies are below {LOW}. Among {base['roots']} popular "
                  f"{eco} projects,\n  {100 * below:.0f}% have a smaller share than that.")
    vulnerable = [r for r in rows if r["vulnerabilities"]]
    if vulnerable:
        print("\nKnown vulnerabilities at the locked version:")
        for r in vulnerable:
            print(f"  {r['name']} {r['version']}: {', '.join(r['vulnerabilities'][:5])}")
    if low:
        print(f"\nLowest scoring dependencies (showing {min(15, len(low))} of {len(low)}):")
        for r in low[:15]:
            print(f"  {r['score']:>4.1f}  {r['name']} {r['version']}  {r['repo']}")
            print(f"        weak checks: {', '.join(r['weak_checks']) or 'none'}")
    print("\nA low score means weak development practices were detected in the repository.")
    print("It does not mean the package is unsafe.")


if __name__ == "__main__":
    if not args:
        raise SystemExit(__doc__)
    main()
