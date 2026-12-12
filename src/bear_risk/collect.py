"""Fetch everything for the chosen roots and write plain CSV tables to data/.

data/ holds package and repo names, so it stays out of git. results/ (made by
analyze.py) only holds aggregates.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

import pandas as pd

from . import sources
from .roots import PINNED, Root, pinned_roots, select_roots

DATA = Path("data")
WORKERS = 8


def _pmap(fn, items):
    with ThreadPoolExecutor(WORKERS) as pool:
        return list(pool.map(fn, items))


def collect(systems=("npm", "pypi"), reselect: bool = False) -> None:
    DATA.mkdir(exist_ok=True)

    # 1. roots
    roots: list[Root] = []
    if reselect or not PINNED.exists():
        log: list[dict] = []
        for system in systems:
            roots += select_roots(system, log)
            seen = [row for row in log if row["system"] == system]
            missing = sum(row["reason"] == "graph error: not found" for row in seen)
            print(f"{system}: walked {len(seen)} candidates, deps.dev had no graph for {missing}")
        pd.DataFrame(log).to_csv(DATA / "root_selection_log.csv", index=False)
    else:
        for system in systems:
            roots += pinned_roots(system)
    roots_df = pd.DataFrame([asdict(r) for r in roots])
    roots_df.to_csv(DATA / "roots.csv", index=False)
    print(f"roots: {len(roots)}")

    # 2. which dependency versions each root pulls in, and how deep
    rows = []
    for r in roots:
        nodes, _ = sources.dependency_graph(r.system, r.name, r.version)
        for n in nodes:
            if n.depth == 0:
                continue
            rows.append({"system": r.system, "root": r.name, "dep": n.name, "version": n.version, "depth": n.depth})
    membership = pd.DataFrame(rows)
    membership.to_csv(DATA / "membership.csv", index=False)

    # 3. source repo and purl for every distinct dependency version
    deps = membership[["system", "dep", "version"]].drop_duplicates().reset_index(drop=True)
    links = _pmap(lambda t: sources.source_repo(*t), deps.itertuples(index=False, name=None))
    deps["repo"] = [repo for repo, _ in links]
    deps["repo_provenance"] = [prov for _, prov in links]
    deps["purl"] = [sources.purl(s, d, v) for s, d, v in deps[["system", "dep", "version"]].itertuples(index=False)]
    deps.to_csv(DATA / "deps.csv", index=False)
    print(f"distinct dependency versions: {len(deps)}")

    # 4. Scorecard for every repo we saw (roots and deps)
    repos = sorted(set(roots_df["repo"]) | set(deps["repo"].dropna()))
    cards = _pmap(sources.scorecard, repos)
    score_rows = []
    for repo, card in zip(repos, cards):
        if card is None:
            score_rows.append({"repo": repo, "date": None, "score": None, "checks": None})
        else:
            score_rows.append({"repo": repo, "date": card.date, "score": card.score, "checks": json.dumps(card.checks)})
    pd.DataFrame(score_rows).to_csv(DATA / "scorecards.csv", index=False)
    print(f"repos: {len(repos)}, with a Scorecard: {sum(c is not None for c in cards)}")

    # 5. OSV: ids per dependency version, then details per id
    ids = sources.osv_ids(list(deps["purl"]))
    vuln_rows = [{"purl": p, "vuln_id": v} for p, vs in ids.items() for v in vs]
    hits = pd.DataFrame(vuln_rows, columns=["purl", "vuln_id"])
    hits.to_csv(DATA / "osv_hits.csv", index=False)
    details = _pmap(sources.vuln, sorted(set(hits["vuln_id"])))
    pd.DataFrame([asdict(d) for d in details], columns=["id", "aliases", "withdrawn", "severity", "published"]).to_csv(
        DATA / "vulns.csv", index=False
    )
    print(f"osv: {len(hits)} hits, {len(details)} distinct advisories")
