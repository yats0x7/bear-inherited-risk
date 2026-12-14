"""The same questions on a much bigger sample.

The 20-root pilot is small enough to check by hand. This step reruns its
aggregate tables on the snapshot behind https://depstudy.airis.org.in/, where
about 10,000 packages per ecosystem were resolved with the real package
managers (pip, npm, cargo, bundler, go) and matched to Scorecard and OSV.

    uv run bear-risk scale

The snapshot files are downloaded once into .cache/scale/ and checked against
the hashes in inputs/depstudy-snapshot.json. Only counts are written.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from collections import Counter
from math import sqrt
from pathlib import Path
from statistics import median

import pandas as pd
import requests

from .analyze import KEY_CHECKS, LOW, RESULTS, THRESHOLDS

SOURCE = "https://depstudy.airis.org.in/out"
PIN = Path("inputs/depstudy-snapshot.json")
CACHE = Path(".cache/scale")

WELL = 7  # a root scoring this or more counts as well-scored
MIN_DEPS = 5  # roots need this many dependencies from other repos
BANDS = ("top", "mid", "tail", "deep")  # popularity tiers, most downloaded first

# package row: name, version, score, known vulns, repo, one char per check
NAME, VERSION, SCORE, VULNS, REPO, CHECKS = range(6)


# ---- snapshot --------------------------------------------------------------


def fetch(name: str) -> bytes:
    path = CACHE / name
    if not path.exists():
        resp = requests.get(f"{SOURCE}/{name}", timeout=120)
        resp.raise_for_status()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(resp.content)
    return path.read_bytes()


def load_snapshot() -> tuple[dict, dict[str, dict]]:
    pin = json.loads(PIN.read_text())
    blobs = {name: fetch(name) for name in pin["files"]}
    for name, blob in blobs.items():
        if hashlib.sha256(blob).hexdigest() != pin["files"][name]:
            raise SystemExit(f"{name} does not match the hash in {PIN}. Delete {CACHE} to refetch, or update the pin.")
    index = json.loads(blobs["index.json"])
    ecos = {e: json.loads(gzip.decompress(blobs[f"eco-{e}.json.gz"])) for e in index["ecos"]}
    return index, ecos


# ---- helpers ---------------------------------------------------------------


def check_value(char: str) -> int | None:
    """Checks are packed one character each: 0-9, t for 10, - for no result."""
    if char == "-":
        return None
    return 10 if char == "t" else int(char)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% interval for a share. Behaves near 0 and 1, unlike p +- 2se."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (centre - half, centre + half)


def analysed_roots(eco: dict, band: str | None = None) -> list[tuple[list, list[list]]]:
    """Roots that count, each with its dependencies from other repos.

    Same rule as the explorer: the root has a Scorecard, at least MIN_DEPS
    dependencies live outside its own repo, and a repo is counted once (the
    most downloaded package wins).
    """
    packages = eco["packages"]
    seen: set[str] = set()
    out = []
    for pkg_index, _rank, dep_indexes, root_band in sorted(eco["roots"], key=lambda r: r[1]):
        if band and root_band != band:
            continue
        root = packages[pkg_index]
        if root[SCORE] is None:
            continue
        deps = [packages[i] for i in dep_indexes]
        if root[REPO]:
            deps = [d for d in deps if d[REPO] != root[REPO]]
        if len(deps) < MIN_DEPS:
            continue
        key = root[REPO] or root[NAME]
        if key in seen:
            continue
        seen.add(key)
        out.append((root, deps))
    return out


def low_share(deps: list[list], cut: float = LOW) -> float | None:
    """Share of a root's scored dependencies that score below the cut-off."""
    scores = [d[SCORE] for d in deps if d[SCORE] is not None]
    if not scores:
        return None
    return sum(s < cut for s in scores) / len(scores)


def dependency_repos(roots: list[tuple[list, list[list]]]) -> dict[str, list]:
    """One scored package row per dependency repo."""
    repos: dict[str, list] = {}
    for _root, deps in roots:
        for d in deps:
            if d[REPO] and d[SCORE] is not None:
                repos.setdefault(d[REPO], d)
    return repos


def median_score(deps: list[list]) -> float | None:
    scores = [d[SCORE] for d in deps if d[SCORE] is not None]
    return median(scores) if scores else None


def rank_correlation(pairs: list[tuple[float, float]]) -> float:
    """Spearman: the plain correlation of the two rankings, ties share a rank."""
    df = pd.DataFrame(pairs, columns=["own", "deps"])
    return df["own"].rank().corr(df["deps"].rank())


def owner(repo: str | None) -> str | None:
    """rust-lang/hashbrown -> rust-lang"""
    return repo.split("/")[0].lower() if repo else None


def shared_low_repos(roots: list[tuple[list, list[list]]]) -> list[str]:
    """Dependency repos scoring below LOW, the ones under most roots first."""
    counts: Counter[str] = Counter()
    for _root, deps in roots:
        counts.update({d[REPO] for d in deps if d[REPO] and d[SCORE] is not None and d[SCORE] < LOW})
    return sorted(counts, key=lambda repo: (-counts[repo], repo))


def score_pairs(
    roots: list[tuple[list, list[list]]], without: frozenset[str] = frozenset(), other_orgs_only: bool = False
) -> list[tuple[float, float]]:
    """(root's score, median score of its dependencies), leaving out the repos in `without`."""
    pairs = []
    for root, deps in roots:
        kept = [d for d in deps if d[REPO] not in without]
        if other_orgs_only:
            kept = [d for d in kept if owner(d[REPO]) != owner(root[REPO])]
        m = median_score(kept)
        if m is not None:
            pairs.append((root[SCORE], m))
    return pairs


def good_root_low_deps(pairs: list[tuple[float, float]]) -> tuple[int, int]:
    """Of the roots scoring LOW or more, how many have dependencies with a median below LOW."""
    good = [m for own, m in pairs if own >= LOW]
    return sum(m < LOW for m in good), len(good)


# ---- tables ----------------------------------------------------------------


def headline(ecos: dict[str, dict]) -> pd.DataFrame:
    rows = []
    for name, eco in ecos.items():
        for band in BANDS:
            roots = analysed_roots(eco, band)
            if not roots:
                continue
            n = len(roots)
            any_low = sum(any(d[SCORE] is not None and d[SCORE] < LOW for d in deps) for _, deps in roots)
            well = [(r, deps) for r, deps in roots if r[SCORE] >= WELL]
            well_low = sum(any(d[SCORE] is not None and d[SCORE] < LOW for d in deps) for _, deps in well)
            lo, hi = wilson(any_low, n)
            shares = pd.Series([s for _, deps in roots if (s := low_share(deps)) is not None])
            rows.append(
                {
                    "ecosystem": name,
                    "band": band,
                    "roots": n,
                    "any low dependency": round(any_low / n, 3),
                    "ci low": round(lo, 3),
                    "ci high": round(hi, 3),
                    "well-scored roots": len(well),
                    "of those, any low dependency": round(well_low / len(well), 3) if well else None,
                    "any unscored dependency": round(sum(any(d[SCORE] is None for d in deps) for _, deps in roots) / n, 3),
                    "any vulnerable dependency": round(sum(any(d[VULNS] for d in deps) for _, deps in roots) / n, 3),
                    "low share q1": round(shares.quantile(0.25), 3),
                    "low share median": round(shares.quantile(0.5), 3),
                    "low share q3": round(shares.quantile(0.75), 3),
                }
            )
    return pd.DataFrame(rows)


def own_vs_inherited(ecos: dict[str, dict]) -> pd.DataFrame:
    """Does a root's own score say anything about its dependencies' scores?

    Then two guesses at why it might: a handful of low repos that everybody
    depends on, and roots that depend on other repos of their own org.
    """
    rows = []
    for name, eco in ecos.items():
        roots = analysed_roots(eco, "top")
        shared = shared_low_repos(roots)
        top10, top50 = frozenset(shared[:10]), frozenset(shared[:50])

        pairs = score_pairs(roots)
        low, good = good_root_low_deps(pairs)
        low10, good10 = good_root_low_deps(score_pairs(roots, without=top10))
        low50, good50 = good_root_low_deps(score_pairs(roots, without=top50))
        other_orgs = score_pairs(roots, other_orgs_only=True)

        deps_total = sum(len(deps) for _, deps in roots)
        same_org = sum(owner(d[REPO]) == owner(root[REPO]) for root, deps in roots for d in deps)
        rows.append(
            {
                "ecosystem": name,
                "roots": len(pairs),
                "rank correlation": round(rank_correlation(pairs), 2) + 0.0,
                "roots scoring 5+": good,
                "of those, median dependency below 5": round(low / good, 3),
                "same without the 10 most shared low repos": round(low10 / good10, 3),
                "same without the 50 most shared": round(low50 / good50, 3),
                "roots under one of those 10": round(sum(any(d[REPO] in top10 for d in deps) for _, deps in roots) / len(roots), 3),
                "dependencies in the root's own org": round(same_org / deps_total, 3),
                "rank correlation without them": round(rank_correlation(other_orgs), 2) + 0.0,  # + 0.0 turns -0.0 into 0.0
            }
        )
    return pd.DataFrame(rows)


def coverage(ecos: dict[str, dict]) -> pd.DataFrame:
    """Distinct dependency packages under the most downloaded roots."""
    rows = []
    for name, eco in ecos.items():
        deps = {d[NAME]: d for _, ds in analysed_roots(eco, "top") for d in ds}.values()
        n = len(deps)
        scored = sum(d[SCORE] is not None for d in deps)
        no_repo = sum(not d[REPO] for d in deps)
        rows.append(
            {
                "ecosystem": name,
                "dependency packages": n,
                "scored": scored,
                "no scorecard": n - scored - no_repo,
                "no repo link": no_repo,
                "scored share": round(scored / n, 3),
            }
        )
    return pd.DataFrame(rows)


def thresholds(ecos: dict[str, dict], checks: list[str]) -> pd.DataFrame:
    key = [checks.index(c) for c in KEY_CHECKS]
    rows = []
    for name, eco in ecos.items():
        repos = list(dependency_repos(analysed_roots(eco, "top")).values())
        for cut in THRESHOLDS:
            values = [[check_value(c) for c in r[CHECKS]] for r in repos]
            rows.append(
                {
                    "ecosystem": name,
                    "cut-off": cut,
                    "scored dependency repos": len(repos),
                    "overall score below": round(sum(r[SCORE] < cut for r in repos) / len(repos), 2),
                    "any of the 4 key checks below": round(
                        sum(any(v[k] is not None and v[k] < cut for k in key) for v in values) / len(repos), 2
                    ),
                    "any check at all below": round(
                        sum(any(x is not None and x < cut for x in v) for v in values) / len(repos), 2
                    ),
                }
            )
    return pd.DataFrame(rows)


def check_table(ecos: dict[str, dict], checks: list[str]) -> pd.DataFrame:
    """Per check: how many dependency repos have a result, and how many fail."""
    rows = []
    for name, eco in ecos.items():
        repos = list(dependency_repos(analysed_roots(eco, "top")).values())
        for i, check in enumerate(checks):
            values = [v for r in repos if (v := check_value(r[CHECKS][i])) is not None]
            rows.append(
                {
                    "ecosystem": name,
                    "check": check,
                    "has result": round(len(values) / len(repos), 3),
                    "fails (below 5)": round(sum(v < LOW for v in values) / len(values), 3) if values else None,
                }
            )
    return pd.DataFrame(rows)


def scale(local: Path | None = None) -> None:
    """Tables for the pinned snapshot, or for one built by `bear-risk snapshot`."""
    if local:
        from .snapshot import load_local

        index, ecos = load_local(local)
        results, origin = local / "results", str(local)
    else:
        index, ecos = load_snapshot()
        results, origin = RESULTS, SOURCE.rsplit("/", 1)[0] + "/"
    results.mkdir(exist_ok=True)
    tables = {
        "scale_headline": headline(ecos),
        "scale_own_vs_inherited": own_vs_inherited(ecos),
        "scale_coverage": coverage(ecos),
        "scale_thresholds": thresholds(ecos, index["checks"]),
        "scale_checks": check_table(ecos, index["checks"]),
    }
    for name, df in tables.items():
        df.to_csv(results / f"{name}.csv", index=False)

    collected = index["snapshot"]["collected"][:10]
    parts = [f"# At scale\n\nSnapshot collected {collected}, from {origin}\n"]
    for name, df in tables.items():
        if name == "scale_checks":
            continue  # 90 rows, read the csv
        parts.append(f"## {name}\n\n{df.to_markdown(index=False)}\n")
    (results / "scale_summary.md").write_text("\n".join(parts))
    print(tables["scale_headline"][["ecosystem", "band", "roots", "any low dependency", "low share median"]].to_string(index=False))
