"""Turn the tables in data/ into aggregate results in results/.

Nothing written here names a dependency or its maintainers. Root names appear
only in the coverage table, since they are the sample.
"""

from __future__ import annotations

import json
from datetime import date, datetime
from pathlib import Path

import pandas as pd

from .vulnstats import depth_table

DATA = Path("data")
RESULTS = Path("results")

LOW = 5  # a repo (or a check) scoring below this counts as low
THRESHOLDS = (4, 5, 6)  # used for the sensitivity table
STALE_DAYS = 14


# ---- loading ---------------------------------------------------------------


def load(as_of: str) -> dict[str, pd.DataFrame]:
    roots = pd.read_csv(DATA / "roots.csv")
    membership = pd.read_csv(DATA / "membership.csv")
    deps = pd.read_csv(DATA / "deps.csv")
    cards = pd.read_csv(DATA / "scorecards.csv")
    hits = pd.read_csv(DATA / "osv_hits.csv")
    vulns = pd.read_csv(DATA / "vulns.csv")

    cards["age_days"] = cards["date"].map(lambda d: age_days(d, as_of))
    return {"roots": roots, "membership": membership, "deps": deps, "cards": cards, "hits": hits, "vulns": vulns}


def age_days(scan_date: str | float, as_of: str) -> float | None:
    if not isinstance(scan_date, str):
        return None
    scanned = datetime.fromisoformat(scan_date.replace("Z", "+00:00")).date()
    return (date.fromisoformat(as_of) - scanned).days


def coverage_status(repo, score, age) -> str:
    """One label per dependency, in the order we check them."""
    if not isinstance(repo, str):
        return "no repo link"
    if pd.isna(score):
        return "no scorecard"
    if age is not None and age > STALE_DAYS:
        return "stale scorecard"
    return "fresh scorecard"


# ---- per-root table (kept in data/, it names roots) -------------------------


def dependency_view(t: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """One row per (root, dependency version) with repo, score and status."""
    m = t["membership"].merge(t["deps"], on=["system", "dep", "version"], how="left")
    m = m.merge(t["cards"][["repo", "score", "age_days", "checks"]], on="repo", how="left")
    m["status"] = [coverage_status(r, s, a) for r, s, a in zip(m["repo"], m["score"], m["age_days"])]
    # the root's own repo can show up as a dependency (monorepo siblings);
    # that is not inherited risk, so drop it
    m = m.merge(t["roots"][["system", "name", "repo"]].rename(columns={"name": "root", "repo": "root_repo"}), on=["system", "root"])
    m["same_repo_as_root"] = m["repo"] == m["root_repo"]
    return m


def per_root(t: dict[str, pd.DataFrame], view: pd.DataFrame) -> pd.DataFrame:
    rows = []
    hits = t["hits"].merge(t["deps"][["purl", "system", "dep", "version"]], on="purl")
    for root in t["roots"].itertuples():
        v = view[(view.system == root.system) & (view.root == root.name) & ~view.same_repo_as_root]
        repos = v.dropna(subset=["score"]).drop_duplicates("repo")
        own = t["cards"].set_index("repo")["score"].get(root.repo)
        rh = hits.merge(v[["dep", "version", "depth"]], on=["dep", "version"])
        rows.append(
            {
                "system": root.system,
                "root": root.name,
                "own_score": own,
                "dep_versions": len(v),
                "dep_repos": v["repo"].nunique(),
                "dep_repos_scored": len(repos),
                "dep_repos_low": int((repos["score"] < LOW).sum()),
                "share_low": (repos["score"] < LOW).mean() if len(repos) else None,
                "min_dep_score": repos["score"].min() if len(repos) else None,
                "osv_hits": rh["vuln_id"].nunique(),
            }
        )
    return pd.DataFrame(rows)


# ---- aggregate tables (go in results/) ---------------------------------------


def roots_coverage(t: dict[str, pd.DataFrame]) -> pd.DataFrame:
    r = t["roots"].merge(t["cards"][["repo", "score", "age_days"]], on="repo", how="left")
    r["status"] = [coverage_status(x, s, a) for x, s, a in zip(r["repo"], r["score"], r["age_days"])]
    return pd.crosstab(r["system"], r["status"], margins=True, margins_name="all")


def coverage_table(view: pd.DataFrame) -> pd.DataFrame:
    """Q0: how much of the tree can we even measure?"""
    v = view[~view.same_repo_as_root].drop_duplicates(["system", "dep", "version"])
    tab = pd.crosstab(v["system"], v["status"], margins=True, margins_name="all")
    order = ["fresh scorecard", "stale scorecard", "no scorecard", "no repo link", "all"]
    tab = tab.reindex(columns=[c for c in order if c in tab.columns], fill_value=0)
    prov = pd.crosstab(v["system"], v["repo_provenance"].fillna("none"), margins=True, margins_name="all")
    return tab.join(prov.add_prefix("link: "))


def check_failures(t: dict[str, pd.DataFrame], view: pd.DataFrame) -> pd.DataFrame:
    """Q1: which checks fail most often, roots vs their dependency repos, by ecosystem."""
    rows = []
    root_repos = set(t["roots"]["repo"])
    cards = t["cards"].dropna(subset=["checks"]).set_index("repo")
    dep_repos = view[~view.same_repo_as_root].dropna(subset=["score"])[["system", "repo"]].drop_duplicates()
    groups = [("root", s, g["repo"]) for s, g in t["roots"].groupby("system")]
    groups += [("dependency", s, g["repo"]) for s, g in dep_repos.groupby("system")]
    for kind, system, repos in groups:
        for repo in repos:
            if repo not in cards.index:
                continue
            for check, score in json.loads(cards.loc[repo, "checks"]).items():
                if score < 0:  # -1 means Scorecard could not decide
                    continue
                rows.append({"kind": kind, "system": system, "check": check, "fail": score < LOW})
    df = pd.DataFrame(rows)
    out = df.groupby(["check", "kind", "system"])["fail"].agg(["mean", "size"]).reset_index()
    out = out.rename(columns={"mean": "fail_rate", "size": "repos_with_result"})
    wide = out.pivot_table(index="check", columns=["kind", "system"], values="fail_rate")
    wide.columns = [f"{k} {s}" for k, s in wide.columns]
    wide = wide.sort_values([c for c in wide.columns if c.startswith("dependency")], ascending=False)
    n = out.pivot_table(index="check", columns=["kind", "system"], values="repos_with_result")
    n.columns = [f"n {k} {s}" for k, s in n.columns]
    return wide.round(2).join(n.astype("Int64"))


def inherited_summary(roots_tab: pd.DataFrame) -> pd.DataFrame:
    """Q2: do well-scored roots still pull in low-scored repos?"""
    rows = []
    for system, g in list(roots_tab.groupby("system")) + [("all", roots_tab)]:
        good = g[g["own_score"] >= 7]
        rows.append(
            {
                "system": system,
                "roots": len(g),
                "median own score": g["own_score"].median(),
                "roots scoring 7+": len(good),
                "...of which inherit at least one repo below 5": int((good["dep_repos_low"] > 0).sum()),
                "median share of dep repos below 5": round(g["share_low"].median(), 2),
                "roots where some dep repo scores lower than the root": int((g["min_dep_score"] < g["own_score"]).sum()),
            }
        )
    return pd.DataFrame(rows).set_index("system")


def osv_by_depth(t: dict[str, pd.DataFrame], view: pd.DataFrame, label: str = "latest") -> pd.DataFrame:
    """Q2 part two: known vulnerabilities by how deep they sit."""
    members = view[~view.same_repo_as_root][["system", "root", "purl", "depth"]]
    return depth_table(members, t["hits"], t["vulns"], label)


def shared_weak_points(view: pd.DataFrame) -> pd.DataFrame:
    """Q3: do many roots lean on the same few repos? Counts only, no names."""
    v = view[~view.same_repo_as_root].dropna(subset=["repo"])
    reach = v.groupby(["system", "repo"]).agg(roots=("root", "nunique"), score=("score", "first")).reset_index()
    rows = []
    for system, g in list(reach.groupby("system")) + [("all", reach)]:
        shared = g[g["roots"] >= 2]
        low_shared = shared[shared["score"] < LOW]
        rows.append(
            {
                "system": system,
                "dep repos": len(g),
                "reached by 2+ roots": len(shared),
                "reached by 3+ roots": int((g["roots"] >= 3).sum()),
                "max roots reached by one repo": int(g["roots"].max()) if len(g) else 0,
                "shared repos scoring below 5": len(low_shared),
                "roots reached by those low shared repos": int(
                    v[v["repo"].isin(low_shared["repo"])]["root"].nunique()
                ),
            }
        )
    return pd.DataFrame(rows).set_index("system")


# Zahan et al. (ICSE-SEIP 2023) found these four practices had the most
# influence on vulnerability counts in npm and PyPI.
KEY_CHECKS = ("Maintained", "Code-Review", "Branch-Protection", "Security-Policy")


def threshold_sensitivity(view: pd.DataFrame) -> pd.DataFrame:
    """Share of dependency repos counted as low under different rules."""
    v = view[~view.same_repo_as_root].dropna(subset=["score"]).drop_duplicates(["system", "repo"])
    checks = v["checks"].map(json.loads)
    rows = []
    for cut in THRESHOLDS:
        key = checks.map(lambda c: any(0 <= c.get(k, -1) < cut for k in KEY_CHECKS))
        anyc = checks.map(lambda c: any(0 <= s < cut for s in c.values()))
        rows.append(
            {
                "cut-off": cut,
                "overall score below": round((v["score"] < cut).mean(), 2),
                "any of the 4 key checks below": round(key.mean(), 2),
                "any check at all below": round(anyc.mean(), 2),
            }
        )
    return pd.DataFrame(rows).set_index("cut-off")


def crosscheck_table(df: pd.DataFrame) -> pd.DataFrame:
    """How far deps.dev's graph is from what npm/uv actually resolve today."""
    df = df[df.get("error", pd.Series(False, index=df.index)) != True]  # noqa: E712
    cols = ["depsdev", "resolver", "both", "only_depsdev", "only_resolver"]
    out = df.groupby("system")[cols].sum()
    out.loc["all"] = out.sum()
    out["roots that match exactly"] = df.assign(exact=(df.only_depsdev == 0) & (df.only_resolver == 0)).groupby("system")["exact"].sum()
    out.loc["all", "roots that match exactly"] = out["roots that match exactly"].iloc[:-1].sum()
    out["roots that match exactly"] = out["roots that match exactly"].astype(int)
    return out


def freshness(t: dict[str, pd.DataFrame]) -> pd.DataFrame:
    a = t["cards"]["age_days"].dropna()
    return pd.DataFrame(
        {
            "repos with a Scorecard": [len(a)],
            "median age (days)": [a.median()],
            "max age (days)": [a.max()],
            f"older than {STALE_DAYS} days": [int((a > STALE_DAYS).sum())],
        }
    )


# ---- entry point -----------------------------------------------------------


def analyze(as_of: str) -> None:
    RESULTS.mkdir(exist_ok=True)
    t = load(as_of)
    view = dependency_view(t)
    roots_tab = per_root(t, view)
    roots_tab.to_csv(DATA / "per_root.csv", index=False)  # names roots, stays local

    tables = {
        "coverage_roots": roots_coverage(t),
        "coverage": coverage_table(view),
        "freshness": freshness(t),
        "q1_check_failures": check_failures(t, view),
        "q2_inherited": inherited_summary(roots_tab),
        "q2_osv_by_depth": osv_by_depth(t, view),
        "q3_shared": shared_weak_points(view),
        "thresholds": threshold_sensitivity(view),
    }
    lock = DATA / "lockfile"
    if (lock / "membership.csv").exists():
        from .lockfile import lockfile_tables

        tables.update(lockfile_tables(lock))
    cross = DATA / "crosscheck" / "per_root.csv"
    if cross.exists():
        tables["crosscheck_depsdev_vs_resolver"] = crosscheck_table(pd.read_csv(cross))

    for name, df in tables.items():
        df.to_csv(RESULTS / f"{name}.csv")
    write_summary(tables, as_of)
    print(f"wrote {len(tables)} tables and summary.md to {RESULTS}/")


def write_summary(tables: dict[str, pd.DataFrame], as_of: str) -> None:
    parts = [f"# Results (as of {as_of})\n", "Generated by `bear-risk analyze`. All tables are aggregates.\n"]
    for name, df in tables.items():
        parts.append(f"## {name}\n")
        parts.append(df.to_markdown() if _has_tabulate() else "```\n" + df.to_string() + "\n```")
        parts.append("")
    (RESULTS / "summary.md").write_text("\n".join(parts))


def _has_tabulate() -> bool:
    try:
        import tabulate  # noqa: F401
    except ImportError:
        return False
    return True
