"""Count OSV advisories without counting the same flaw twice.

OSV often has a GHSA and a PYSEC entry for one bug, linked through aliases
(usually a shared CVE). We group ids that share any alias and count groups.
"""

from __future__ import annotations

import ast

import pandas as pd

BANDS = {1: "1 (direct)", 2: "2", 3: "3+"}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MODERATE", "LOW", "UNRATED"]


def _aliases(value) -> list[str]:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.startswith("["):
        return ast.literal_eval(value)
    return []


def canonical_ids(vulns: pd.DataFrame) -> dict[str, str]:
    """Map every advisory id to one id per group of aliases (union-find)."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    for row in vulns.itertuples():
        find(row.id)
        for alias in _aliases(row.aliases):
            union(row.id, alias)
    return {vid: find(vid) for vid in vulns["id"]}


def worst_severity(labels) -> str:
    present = {str(s).upper() for s in labels if isinstance(s, str) and s}
    for s in SEVERITY_ORDER:
        if s in present:
            return s
    return "UNRATED"


def depth_table(members: pd.DataFrame, hits: pd.DataFrame, vulns: pd.DataFrame, label: str) -> pd.DataFrame:
    """members: system, root, purl, depth. hits: purl, vuln_id."""
    vulns = vulns[vulns["withdrawn"] != True]  # noqa: E712
    canon = canonical_ids(vulns)
    hits = hits[hits["vuln_id"].isin(canon)].assign(flaw=lambda d: d["vuln_id"].map(canon))
    members = members.assign(depth_band=members["depth"].clip(upper=3).map(BANDS))
    m = members.merge(hits, on="purl")
    out = members.groupby(["system", "depth_band"]).agg(dep_versions=("purl", "nunique")).join(
        m.groupby(["system", "depth_band"]).agg(
            vulnerable_dep_versions=("purl", "nunique"),
            distinct_flaws=("flaw", "nunique"),
            roots_affected=("root", "nunique"),
        )
    )
    out = out.fillna(0).astype(int)
    out.insert(0, "resolution", label)
    return out


def severity_table(members: pd.DataFrame, hits: pd.DataFrame, vulns: pd.DataFrame) -> pd.DataFrame:
    """Distinct flaws per ecosystem by the worst severity any alias gives."""
    vulns = vulns[vulns["withdrawn"] != True]  # noqa: E712
    canon = canonical_ids(vulns)
    v = vulns.assign(flaw=vulns["id"].map(canon))
    sev = v.groupby("flaw")["severity"].agg(worst_severity)
    m = members[["system", "purl"]].drop_duplicates().merge(hits, on="purl")
    m = m[m["vuln_id"].isin(canon)].assign(flaw=lambda d: d["vuln_id"].map(canon)).drop_duplicates(["system", "flaw"])
    m["severity"] = m["flaw"].map(sev)
    tab = pd.crosstab(m["system"], m["severity"], margins=True, margins_name="all")
    return tab.reindex(columns=[c for c in SEVERITY_ORDER + ["all"] if c in tab.columns])


def lockfile_summary(members: pd.DataFrame, hits: pd.DataFrame, vulns: pd.DataFrame, then: pd.DataFrame) -> pd.DataFrame:
    """Per ecosystem: roots resolved, roots affected at any depth, and how many flaws came out after the lock."""
    cutoff = then["cutoff"].iloc[0]
    vulns = vulns[vulns["withdrawn"] != True]  # noqa: E712
    canon = canonical_ids(vulns)
    # a flaw is as old as its earliest record
    first_seen = vulns.assign(flaw=vulns["id"].map(canon)).groupby("flaw")["published"].min()
    m = members.merge(hits[hits["vuln_id"].isin(canon)], on="purl")
    m = m.assign(flaw=m["vuln_id"].map(canon))
    rows = []
    for system in [*sorted(then["system"].unique()), "all"]:
        pick = lambda d: d if system == "all" else d[d["system"] == system]  # noqa: E731
        flaws = pick(m)["flaw"].unique()
        rows.append(
            {
                "system": system,
                "roots": len(pick(then)),
                "roots resolved": pick(members)["root"].nunique(),
                "roots with an affected version": pick(m)["root"].nunique(),
                "distinct flaws": len(flaws),
                f"published after {cutoff}": int((first_seen.reindex(flaws).str[:10] > cutoff).sum()),
            }
        )
    return pd.DataFrame(rows).set_index("system")
