"""Pick the root packages to study.

Rule: walk each ecosystem's download ranking from the top and keep a package
when
  1. deps.dev knows its default version,
  2. deps.dev resolves that version's dependency graph without an error,
  3. it has at least MIN_DIRECT direct dependencies, and
  4. deps.dev links it to a GitHub source repo (so it can have a Scorecard),
  5. no root picked earlier lives in the same repo (keeps monorepos from
     filling the sample).
Stop after N_PER_ECOSYSTEM packages per ecosystem.

Steps 1, 2 and 4 ask deps.dev, so the pick depends on the day it is made.
The roots behind the published results are saved in inputs/pilot-roots.csv
and reused unless a new pick is asked for.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from pathlib import Path

from . import sources

N_PER_ECOSYSTEM = 10
MIN_DIRECT = 3
MAX_CANDIDATES = 400  # how far down the ranking we are willing to walk

INPUTS = Path("inputs")
NPM_RANKING = INPUTS / "npm-high-impact-1.13.0-top-download.js"
PYPI_RANKING = INPUTS / "top-pypi-30-days.json"
PINNED = INPUTS / "pilot-roots.csv"


@dataclass
class Root:
    system: str
    name: str
    version: str
    repo: str
    rank: int  # position in the download ranking, 1-based
    n_direct: int
    n_total: int  # dependency nodes, not counting the root


def ranking(system: str) -> list[str]:
    if system == "npm":
        return re.findall(r"'([^']+)'", NPM_RANKING.read_text())
    rows = json.loads(PYPI_RANKING.read_text())["rows"]
    return [r["project"] for r in rows]


def check_candidate(system: str, name: str, rank: int, version: str | None = None) -> tuple[Root | None, str]:
    """Return (root, "") if the package qualifies, else (None, reason)."""
    version = version or sources.default_version(system, name)
    if not version:
        return None, "no default version"
    nodes, error = sources.dependency_graph(system, name, version)
    if error or not nodes:
        return None, f"graph error: {error or 'empty'}"
    direct = sum(1 for n in nodes if n.depth == 1)
    if direct < MIN_DIRECT:
        return None, f"{direct} direct deps"
    repo, _ = sources.source_repo(system, name, version)
    if not repo:
        return None, "no GitHub repo"
    return Root(system, name, version, repo, rank, direct, len(nodes) - 1), ""


def select_roots(system: str, log: list[dict] | None = None) -> list[Root]:
    picked: list[Root] = []
    for rank, name in enumerate(ranking(system)[:MAX_CANDIDATES], start=1):
        root, reason = check_candidate(system, name, rank)
        if root and any(p.repo == root.repo for p in picked):
            root, reason = None, "same repo as an earlier root"
        if log is not None:
            log.append({"system": system, "rank": rank, "name": name, "kept": root is not None, "reason": reason})
        if root:
            picked.append(root)
            if len(picked) == N_PER_ECOSYSTEM:
                break
    return picked


def pinned_roots(system: str) -> list[Root]:
    """The saved pick, each root at the version it had then."""
    roots = []
    with PINNED.open() as f:
        for row in csv.DictReader(f):
            if row["system"] != system:
                continue
            root, reason = check_candidate(system, row["name"], int(row["rank"]), row["version"])
            if not root:
                raise SystemExit(f"pinned root {row['name']} {row['version']} no longer qualifies: {reason}")
            roots.append(root)
    return roots
