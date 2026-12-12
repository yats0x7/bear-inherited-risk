"""Resolve roots with the real package managers instead of deps.dev.

Two uses:
  * a time-shifted view: resolve each root as a project would have locked it
    a year ago (npm --before, uv --exclude-newer), then ask OSV about those
    versions. A fresh resolve of the latest versions almost never has known
    vulnerabilities, a lockfile that has sat around for a year often does.
  * a cross-check: resolve today and compare the package set with deps.dev.

Needs npm and uv on PATH. Nothing gets installed, npm only writes a lockfile
and runs with --ignore-scripts.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from collections import deque
from dataclasses import asdict
from datetime import date, timedelta
from pathlib import Path

import pandas as pd

from . import sources
from .http import fetch_json
from .vulnstats import depth_table, lockfile_summary, severity_table

PYTHON_VERSION = "3.12"


# ---- picking the version a project would have used then ---------------------


def version_as_of(system: str, name: str, cutoff: str) -> str | None:
    """Newest stable version published on or before cutoff (YYYY-MM-DD)."""
    data = fetch_json(f"{sources.DEPSDEV}/systems/{system}/packages/{sources._pkg(name)}")
    ok = [
        v
        for v in data.get("versions", [])
        if v.get("publishedAt", "9999")[:10] <= cutoff and not sources.PRERELEASE.search(v["versionKey"]["version"])
    ]
    if not ok:
        return None
    return max(ok, key=lambda v: v["publishedAt"])["versionKey"]["version"]


# ---- npm ------------------------------------------------------------------


def npm_lock(name: str, version: str, before: str | None, workdir: Path) -> dict:
    workdir.mkdir(parents=True, exist_ok=True)
    pkg = {"name": "bear-probe", "version": "0.0.0", "private": True, "dependencies": {name: version}}
    (workdir / "package.json").write_text(json.dumps(pkg))
    cmd = ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]
    if before:
        cmd.append(f"--before={before}")
    subprocess.run(cmd, cwd=workdir, check=True, capture_output=True)
    return json.loads((workdir / "package-lock.json").read_text())


def npm_nodes(lock: dict, root: str) -> list[tuple[str, str, int]]:
    """(name, version, depth) for everything under root in a v3 lockfile.

    Follows Node's lookup rule: a dependency of node_modules/a is found in
    node_modules/a/node_modules/x first, then in each parent folder.
    """
    packages = lock["packages"]

    def find(from_path: str, dep: str) -> str | None:
        base = from_path
        while True:
            candidate = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
            if candidate in packages:
                return candidate
            if not base:
                return None
            # step out one node_modules level
            cut = base.rfind("/node_modules/")
            base = base[:cut] if cut != -1 else ""

    start = find("", root)
    if start is None:
        return []
    depth = {start: 0}
    queue = deque([start])
    while queue:
        path = queue.popleft()
        info = packages[path]
        wanted = {**info.get("dependencies", {}), **info.get("optionalDependencies", {})}
        for dep in wanted:
            child = find(path, dep)
            if child and child not in depth:
                depth[child] = depth[path] + 1
                queue.append(child)

    out = []
    for path, d in depth.items():
        if d == 0:
            continue
        info = packages[path]
        name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
        out.append((name, info["version"], d))
    return out


# ---- PyPI -----------------------------------------------------------------

REQ_LINE = re.compile(r"^([A-Za-z0-9_.\-]+)==([^\s;]+)")


def uv_compile(name: str, version: str, before: str | None, workdir: Path) -> str:
    workdir.mkdir(parents=True, exist_ok=True)
    (workdir / "req.in").write_text(f"{name}=={version}\n")
    cmd = ["uv", "pip", "compile", "req.in", "--python-version", PYTHON_VERSION, "--no-header", "-o", "requirements.txt"]
    if before:
        cmd += ["--exclude-newer", before]
    subprocess.run(cmd, cwd=workdir, check=True, capture_output=True)
    return (workdir / "requirements.txt").read_text()


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def uv_nodes(text: str, root: str) -> list[tuple[str, str, int]]:
    """Parse `uv pip compile` output and its '# via' notes into depths."""
    versions: dict[str, str] = {}
    parents: dict[str, list[str]] = {}
    current = None
    for line in text.splitlines():
        m = REQ_LINE.match(line)
        if m:
            current = normalize(m.group(1))
            versions[current] = m.group(2)
            parents[current] = []
            continue
        note = line.strip().lstrip("#").strip()
        if current and note:
            note = note.removeprefix("via").strip()
            if note and not note.startswith("-r"):
                parents[current].append(normalize(note))

    children: dict[str, list[str]] = {}
    for child, ps in parents.items():
        for p in ps:
            children.setdefault(p, []).append(child)

    root = normalize(root)
    depth = {root: 0}
    queue = deque([root])
    while queue:
        p = queue.popleft()
        for c in children.get(p, []):
            if c not in depth:
                depth[c] = depth[p] + 1
                queue.append(c)
    return [(n, versions[n], d) for n, d in depth.items() if d > 0]


# ---- driving it ------------------------------------------------------------


def resolve(system: str, name: str, version: str, before: str | None, workdir: Path) -> list[tuple[str, str, int]]:
    if system == "npm":
        return npm_nodes(npm_lock(name, version, before, workdir), name)
    return uv_nodes(uv_compile(name, version, before, workdir), name)


def collect_lockfiles(as_of: str, days_back: int = 365, out: Path = Path("data/lockfile")) -> None:
    """Resolve every root as of `days_back` days before as_of, then query OSV."""
    for tool in ("npm", "uv"):
        if not shutil.which(tool):
            raise SystemExit(f"{tool} not found. The lockfile step needs npm and uv, or skip it with --no-lockfiles.")
    out.mkdir(parents=True, exist_ok=True)
    cutoff = (date.fromisoformat(as_of) - timedelta(days=days_back)).isoformat()
    roots = pd.read_csv("data/roots.csv")
    rows, picked = [], []
    with tempfile.TemporaryDirectory() as tmp:
        for r in roots.itertuples():
            old = version_as_of(r.system, r.name, cutoff)
            picked.append({"system": r.system, "root": r.name, "version_then": old, "cutoff": cutoff})
            if not old:
                continue
            try:
                nodes = resolve(r.system, r.name, old, cutoff, Path(tmp) / r.system / r.name.replace("/", "__"))
            except subprocess.CalledProcessError as e:
                picked[-1]["error"] = (e.stderr or b"").decode()[-300:]
                continue
            for dep, ver, d in nodes:
                rows.append({"system": r.system, "root": r.name, "dep": dep, "version": ver, "depth": d})
    pd.DataFrame(picked).to_csv(out / "roots_then.csv", index=False)
    m = pd.DataFrame(rows)
    m["purl"] = [sources.purl(s, d, v) for s, d, v in m[["system", "dep", "version"]].itertuples(index=False)]
    m.to_csv(out / "membership.csv", index=False)

    ids = sources.osv_ids(sorted(set(m["purl"])))
    hits = pd.DataFrame([{"purl": p, "vuln_id": v} for p, vs in ids.items() for v in vs], columns=["purl", "vuln_id"])
    hits.to_csv(out / "osv_hits.csv", index=False)
    details = [sources.vuln(v) for v in sorted(set(hits["vuln_id"]))]
    pd.DataFrame([asdict(d) for d in details], columns=["id", "aliases", "withdrawn", "severity", "published"]).to_csv(
        out / "vulns.csv", index=False
    )
    print(f"lockfiles as of {cutoff}: {len(m)} dependency rows, {len(hits)} OSV hits, {len(details)} OSV records before alias merging")


def lockfile_tables(out: Path) -> dict[str, pd.DataFrame]:
    m = pd.read_csv(out / "membership.csv")
    hits = pd.read_csv(out / "osv_hits.csv")
    vulns = pd.read_csv(out / "vulns.csv")
    then = pd.read_csv(out / "roots_then.csv")
    cutoff = then["cutoff"].iloc[0]
    return {
        "q2_lockfile_summary": lockfile_summary(m, hits, vulns, then),
        "q2_osv_by_depth_lockfile": depth_table(m, hits, vulns, f"lockfile {cutoff}"),
        "q2_osv_severity_lockfile": severity_table(m, hits, vulns),
    }


def compare_with_depsdev(out: Path = Path("data/crosscheck")) -> pd.DataFrame:
    """Resolve each root today with npm/uv and compare names with deps.dev."""
    out.mkdir(parents=True, exist_ok=True)
    roots = pd.read_csv("data/roots.csv")
    dd = pd.read_csv("data/membership.csv")
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for r in roots.itertuples():
            try:
                real = resolve(r.system, r.name, r.version, None, Path(tmp) / r.system / r.name.replace("/", "__"))
            except subprocess.CalledProcessError:
                rows.append({"system": r.system, "root": r.name, "error": True})
                continue
            norm = (lambda n: n) if r.system == "npm" else normalize
            a = {norm(n) for n in dd[(dd.system == r.system) & (dd.root == r.name)]["dep"]}
            b = {norm(n) for n, _, _ in real}
            rows.append(
                {
                    "system": r.system,
                    "root": r.name,
                    "depsdev": len(a),
                    "resolver": len(b),
                    "both": len(a & b),
                    "only_depsdev": len(a - b),
                    "only_resolver": len(b - a),
                }
            )
    df = pd.DataFrame(rows)
    df.to_csv(out / "per_root.csv", index=False)
    return df
