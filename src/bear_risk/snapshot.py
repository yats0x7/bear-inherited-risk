"""Build a snapshot in the format `bear-risk scale` reads, from public sources.

    uv run bear-risk snapshot --limit 200      # 200 roots per ecosystem
    uv run bear-risk scale --snapshot work/snapshot
    uv run bear-risk compare                   # against the pinned snapshot

For each root: newest release, resolved dependency list, source repo,
Scorecard and OSV count. npm and PyPI trees come from deps.dev, RubyGems
from gems.py, Go from the go tool (gomod.py) and crates.io from cargo
(cargo.py).

Roots default to the ones in the pinned snapshot, so both can be compared
package by package. --ranking takes a file with one name per line instead.
Everything is cached under .cache/, so a stopped run picks up where it was.
"""

from __future__ import annotations

import gzip
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from . import cargo, gems, gomod, sources
from .analyze import LOW, RESULTS
from .http import fetch_json
from .scale import MIN_DEPS, NAME, SCORE, VERSION, VULNS, WELL, analysed_roots, load_snapshot

OUT = Path("work/snapshot")
WORKERS = 8

# ecosystem -> name OSV uses for it
ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "cargo": "crates.io", "rubygems": "RubyGems", "go": "Go"}

# order of the per-check characters in a package row
CHECKS = (
    "Maintained",
    "Code-Review",
    "Branch-Protection",
    "Security-Policy",
    "Token-Permissions",
    "Dangerous-Workflow",
    "Pinned-Dependencies",
    "Binary-Artifacts",
    "SAST",
    "Fuzzing",
    "License",
    "Signed-Releases",
    "Packaging",
    "CII-Best-Practices",
    "Vulnerabilities",
    "Dependency-Update-Tool",
    "CI-Tests",
    "Contributors",
)


def band(rank: int) -> str:
    if rank <= 10_000:
        return "top"
    if rank <= 20_000:
        return "mid"
    return "tail" if rank <= 40_000 else "deep"


def spread(items: list, limit: int | None) -> list:
    """Every k-th item, so a small run still covers the whole ranking."""
    if not limit or limit >= len(items):
        return items
    step = len(items) / limit
    return [items[int(i * step)] for i in range(limit)]


def read_ranking(path: Path) -> list[tuple[str, int]]:
    names = [line.strip() for line in path.read_text().splitlines() if line.strip()]
    return [(name, rank) for rank, name in enumerate(names, start=1)]


def pinned_roots(eco: dict) -> list[tuple[str, int]]:
    rows = sorted(eco["roots"], key=lambda r: r[1])
    return [(eco["packages"][r[0]][NAME], r[1]) for r in rows]


# ---- one root --------------------------------------------------------------


def resolve(eco: str, name: str) -> tuple[str, list[tuple[str, str]]] | None:
    """(version, [(dependency, version)]) for the newest release, or None."""
    version = sources.default_version(eco, name)
    if not version:
        return None
    if eco == "go":
        deps = gomod.resolve(name, version)
    elif eco == "rubygems":
        deps = gems.resolve(name, version)
    elif eco == "cargo" and cargo.available():
        deps = cargo.resolve(name, version)
    else:
        nodes, error = sources.dependency_graph(eco, name, version)
        deps = None if error or not nodes else [(n.name, n.version) for n in nodes if n.depth > 0]
    if deps is None:
        return None
    return version, deps


# ---- lookups for every package we saw ---------------------------------------


def osv_version(eco: str, version: str) -> str:
    if eco == "go":
        return version.removeprefix("v").removesuffix("+incompatible")
    return version


def osv_counts(eco: str, packages: list[tuple[str, str]], chunk: int = 500) -> dict[tuple[str, str], int]:
    """Number of OSV advisories that list each exact version as affected."""
    out: dict[tuple[str, str], int] = {}
    for start in range(0, len(packages), chunk):
        batch = packages[start : start + chunk]
        queries = [
            {"package": {"name": n, "ecosystem": ECOSYSTEMS[eco]}, "version": osv_version(eco, v)} for n, v in batch
        ]
        data = fetch_json(f"{sources.OSV}/querybatch", body={"queries": queries})
        for key, query, res in zip(batch, queries, data.get("results", [])):
            count = len(res.get("vulns", []))
            token = res.get("next_page_token")
            while token:
                more = fetch_json(f"{sources.OSV}/querybatch", body={"queries": [{**query, "page_token": token}]})
                more = more["results"][0]
                count += len(more.get("vulns", []))
                token = more.get("next_page_token")
            out[key] = count
    return out


def check_string(checks: dict[str, int]) -> str:
    """One character per check: 0-9, t for 10, - for no result."""

    def char(score: int | None) -> str:
        if score is None or score < 0:
            return "-"
        return "t" if score >= 10 else str(int(score))

    return "".join(char(checks.get(name)) for name in CHECKS)


# ---- one ecosystem ---------------------------------------------------------


def build(eco: str, roots: list[tuple[str, int]]) -> dict:
    with ThreadPoolExecutor(4 if eco in ("go", "cargo") else WORKERS) as pool:
        resolved = list(pool.map(lambda r: resolve(eco, r[0]), roots))
    trees = [(name, rank, *res) for (name, rank), res in zip(roots, resolved) if res]
    print(f"{eco}: resolved {len(trees)} of {len(roots)} roots")

    versions = sorted({(name, version) for name, _, version, _ in trees} | {d for *_, deps in trees for d in deps})
    repos = sources.repo_links(eco, versions)
    with ThreadPoolExecutor(WORKERS) as pool:
        wanted = sorted({r for r in repos.values() if r})
        cards = dict(zip(wanted, pool.map(sources.scorecard, wanted)))
    vulns = osv_counts(eco, versions)
    print(f"{eco}: {len(versions)} package versions, {len(wanted)} repos, {sum(c is not None for c in cards.values())} scored")

    index = {key: i for i, key in enumerate(versions)}
    packages = []
    for key in versions:
        repo = repos.get(key)
        card = cards.get(repo) if repo else None
        packages.append(
            [
                key[0],
                key[1],
                card.score if card else None,
                vulns.get(key, 0),
                repo.removeprefix("github.com/") if repo else "",
                check_string(card.checks) if card else "",
            ]
        )

    rows = []
    for name, rank, version, deps in trees:
        own = repos.get((name, version))
        # what a root pulls in from its own repo is not inherited
        outside = [index[d] for d in deps if not own or repos.get(d) != own]
        rows.append([index[(name, version)], rank, sorted(set(outside)), band(rank)])
    return {"sampled": len(roots), "resolved": len(trees), "packages": packages, "roots": rows}


def snapshot(ecos: list[str], limit: int | None = None, ranking: Path | None = None, out: Path = OUT) -> None:
    if "go" in ecos and not gomod.available():
        raise SystemExit("go is not installed, leave it out with --eco")
    if "cargo" in ecos and not cargo.available():
        print("cargo is not installed: crates.io trees will come from deps.dev, which fails for about half the crates")
    if ranking and len(ecos) != 1:
        raise SystemExit("--ranking needs exactly one --eco")
    pinned = None if ranking else load_snapshot()[1]

    out.mkdir(parents=True, exist_ok=True)
    for eco in ecos:
        roots = read_ranking(ranking) if ranking else pinned_roots(pinned[eco])
        data = build(eco, spread(roots, limit))
        (out / f"eco-{eco}.json.gz").write_bytes(gzip.compress(json.dumps(data).encode()))

    index = {
        "snapshot": {
            "collected": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "dependencies_from": "deps.dev (npm, pypi), RubyGems compact index, go list, cargo tree",
            "sample": f"{limit} per ecosystem" if limit else "all",
        },
        "checks": list(CHECKS),
        "well": float(WELL),
        "low": float(LOW),
        "min_deps": MIN_DEPS,
        "ecos": sorted({p.name[4:-8] for p in out.glob("eco-*.json.gz")}, key=list(ECOSYSTEMS).index),
    }
    (out / "index.json").write_text(json.dumps(index))


# ---- check against the pinned snapshot --------------------------------------


def load_local(path: Path) -> tuple[dict, dict[str, dict]]:
    index = json.loads((path / "index.json").read_text())
    ecos = {e: json.loads(gzip.decompress((path / f"eco-{e}.json.gz").read_bytes())) for e in index["ecos"]}
    return index, ecos


def _trees(eco: dict) -> dict[str, tuple[list, list[list]]]:
    return {eco["packages"][r[0]][NAME]: (eco["packages"][r[0]], [eco["packages"][i] for i in r[2]]) for r in eco["roots"]}


def _any_low(deps: list[list]) -> bool:
    return any(d[SCORE] is not None and d[SCORE] < LOW for d in deps)


def compare(path: Path = OUT) -> pd.DataFrame:
    """How close a rebuilt snapshot is to the pinned one, root by root."""
    _, pinned = load_snapshot()
    _, built = load_local(path)
    rows = []
    for name, eco in built.items():
        ours, theirs = _trees(eco), _trees(pinned[name])
        shared = sorted(set(ours) & set(theirs))
        # roots with no dependencies on either side would count as a perfect
        # match, so the overlap only looks at roots that have some
        overlap, same_version, same_scored, same_low = [], 0, 0, 0
        for root in shared:
            (mine, my_deps), (other, other_deps) = ours[root], theirs[root]
            a, b = {d[NAME] for d in my_deps}, {d[NAME] for d in other_deps}
            if a | b:
                overlap.append(len(a & b) / len(a | b))
            same_version += mine[VERSION] == other[VERSION]
            same_scored += (mine[SCORE] is None) == (other[SCORE] is None)
            same_low += _any_low(my_deps) == _any_low(other_deps)

        # same package version on both sides: did it get the same score?
        theirs_by_version = {(p[NAME], p[VERSION]): p for p in pinned[name]["packages"]}
        pairs = [(p, theirs_by_version[(p[NAME], p[VERSION])]) for p in eco["packages"] if (p[NAME], p[VERSION]) in theirs_by_version]
        same_score = sum(
            (a[SCORE] is None) == (b[SCORE] is None) and (a[SCORE] is None or abs(a[SCORE] - b[SCORE]) < 0.1)
            for a, b in pairs
        )

        # the root rule on both sides, then only roots that pass it in both
        subset = {
            "packages": pinned[name]["packages"],
            "roots": [r for r in pinned[name]["roots"] if pinned[name]["packages"][r[0]][NAME] in ours],
        }
        kept_here = {root[NAME]: deps for root, deps in analysed_roots(eco)}
        kept_there = {root[NAME]: deps for root, deps in analysed_roots(subset)}
        both = sorted(set(kept_here) & set(kept_there))
        here, there = [kept_here[r] for r in both], [kept_there[r] for r in both]

        def share(trees, test):
            return round(sum(map(test, trees)) / len(trees), 3) if trees else None

        n = len(shared)
        rows.append(
            {
                "ecosystem": name,
                "roots asked for": eco["sampled"],
                "roots resolved": n,
                "same version": round(same_version / n, 3),
                "roots with dependencies": len(overlap),
                "identical dependency names": round(sum(o == 1.0 for o in overlap) / len(overlap), 3),
                "mean overlap of names": round(sum(overlap) / len(overlap), 3),
                "root scored in both or neither": round(same_scored / n, 3),
                "same answer on any low dependency": round(same_low / n, 3),
                "package versions in both": len(pairs),
                "of those, same score": round(same_score / len(pairs), 3) if pairs else None,
                "analysed roots, rebuilt": len(kept_here),
                "analysed roots, pinned": len(kept_there),
                "analysed in both": len(both),
                "any low dependency, rebuilt": share(here, _any_low),
                "any low dependency, pinned": share(there, _any_low),
                "any vulnerable dependency, rebuilt": share(here, lambda ds: any(d[VULNS] for d in ds)),
                "any vulnerable dependency, pinned": share(there, lambda ds: any(d[VULNS] for d in ds)),
            }
        )
    table = pd.DataFrame(rows)
    RESULTS.mkdir(exist_ok=True)
    table.to_csv(RESULTS / "snapshot_compare.csv", index=False)
    print(table.T.to_string(header=False))
    return table
