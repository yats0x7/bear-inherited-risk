"""Thin wrappers around deps.dev, the Scorecard API and OSV."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from urllib.parse import quote

from .http import NotFound, fetch_json

DEPSDEV = "https://api.deps.dev/v3"
SCORECARD = "https://api.scorecard.dev/projects"
OSV = "https://api.osv.dev/v1"

SYSTEMS = {"npm": "npm", "pypi": "pypi"}


def _pkg(name: str) -> str:
    return quote(name, safe="")


# ---- deps.dev ---------------------------------------------------------------


PRERELEASE = re.compile(r"-|\.dev|\d(a|b|rc)\d|alpha|beta", re.IGNORECASE)


def default_version(system: str, name: str) -> str | None:
    """The version a fresh install would get.

    Usually deps.dev's default. Some PyPI packages have a pre-release marked
    as default (google-auth 3.0.0.dev0 at the time of writing), so then we
    take the newest stable release instead.
    """
    try:
        data = fetch_json(f"{DEPSDEV}/systems/{system}/packages/{_pkg(name)}")
    except NotFound:
        return None
    versions = data.get("versions", [])
    for v in versions:
        # Go tags do not follow the pre-release pattern (pseudo-versions have a dash)
        if v.get("isDefault") and (system == "go" or not PRERELEASE.search(v["versionKey"]["version"])):
            return v["versionKey"]["version"]
    stable = [
        v for v in versions if not PRERELEASE.search(v["versionKey"]["version"]) and not v.get("isDeprecated")
    ]
    if not stable:
        return None
    return max(stable, key=lambda v: v.get("publishedAt", ""))["versionKey"]["version"]


@dataclass
class Node:
    name: str
    version: str
    depth: int  # 0 = the root itself, 1 = direct dependency, ...
    relation: str  # SELF, DIRECT or INDIRECT as deps.dev reports it


def dependency_graph(system: str, name: str, version: str) -> tuple[list[Node], str]:
    """Resolved dependency graph for one package version.

    Returns the nodes with their shortest depth from the root, plus any
    error text deps.dev attached to the graph (empty string if none).
    """
    url = f"{DEPSDEV}/systems/{system}/packages/{_pkg(name)}/versions/{quote(version, safe='')}:dependencies"
    try:
        data = fetch_json(url)
    except NotFound:
        return [], "not found"
    return nodes_with_depth(data), data.get("error", "")


def nodes_with_depth(graph: dict) -> list[Node]:
    """Breadth-first walk from node 0 so each node gets its shortest depth."""
    nodes = graph.get("nodes", [])
    if not nodes:
        return []
    children: dict[int, list[int]] = {}
    for e in graph.get("edges", []):
        children.setdefault(e["fromNode"], []).append(e["toNode"])

    depth = {0: 0}
    queue = deque([0])
    while queue:
        i = queue.popleft()
        for j in children.get(i, []):
            if j not in depth:
                depth[j] = depth[i] + 1
                queue.append(j)

    out = []
    for i, n in enumerate(nodes):
        if i not in depth:
            continue  # unreachable, should not happen
        key = n["versionKey"]
        out.append(Node(key["name"], key["version"], depth[i], n.get("relation", "")))
    return out


BAD_OWNERS = {"sponsors"}  # funding links that registries list as the source


def source_repo(system: str, name: str, version: str) -> tuple[str | None, str]:
    """GitHub repo deps.dev links to this version, like 'github.com/o/r'.

    Returns (repo, provenance). A link backed by a publish attestation wins
    over one taken from package metadata, which anyone can type in.
    """
    url = f"{DEPSDEV}/systems/{system}/packages/{_pkg(name)}/versions/{quote(version, safe='')}"
    try:
        data = fetch_json(url)
    except NotFound:
        return None, ""
    return repo_link(data)


def repo_link(version: dict) -> tuple[str | None, str]:
    """Pick the GitHub repo out of a deps.dev version record."""
    candidates = []
    for rel in version.get("relatedProjects", []):
        pid = rel["projectKey"]["id"].lower()
        if rel.get("relationType") != "SOURCE_REPO" or not pid.startswith("github.com/"):
            continue
        parts = pid.split("/")
        if len(parts) != 3 or parts[1] in BAD_OWNERS:
            continue
        candidates.append((pid, rel.get("relationProvenance", "")))
    if not candidates:
        return None, ""
    candidates.sort(key=lambda c: c[1] == "UNVERIFIED_METADATA")  # verified first
    return candidates[0]


def repo_links(system: str, versions: list[tuple[str, str]], chunk: int = 2000) -> dict[tuple[str, str], str | None]:
    """repo_link for many versions at once, through deps.dev's batch endpoint."""
    out: dict[tuple[str, str], str | None] = {}
    for start in range(0, len(versions), chunk):
        batch = versions[start : start + chunk]
        body = {
            "requests": [
                {"versionKey": {"system": system.upper(), "name": n, "version": v}} for n, v in batch
            ]
        }
        while True:
            data = fetch_json(f"{DEPSDEV}alpha/versionbatch", body=body)
            for resp in data.get("responses", []):
                key = resp["request"]["versionKey"]
                out[(key["name"], key["version"])] = repo_link(resp.get("version", {}))[0]
            token = data.get("nextPageToken")
            if not token:
                break
            body = {**body, "pageToken": token}
    return out


# ---- Scorecard -------------------------------------------------------------


@dataclass
class Scorecard:
    repo: str
    date: str  # ISO timestamp of the scan
    score: float
    checks: dict[str, int]  # check name -> 0..10, or -1 when inconclusive


def scorecard(repo: str) -> Scorecard | None:
    """Scorecard result for a repo like 'github.com/owner/name'.

    The Scorecard API is case sensitive and deps.dev hands out lower-cased
    repo names, so a miss is retried under the spelling in deps.dev's
    project record. If the API still has nothing, deps.dev's own copy of
    the result is used. That copy can be months old, the date says so.
    """
    data = _scorecard_api(repo)
    if data is None:
        try:
            project = fetch_json(f"{DEPSDEV}/projects/{_pkg(repo)}")
        except NotFound:
            return None
        copy = project.get("scorecard")
        if not copy:
            return None
        name = copy.get("repository", {}).get("name", repo)
        data = _scorecard_api(name) if name != repo else None
        if data is None:
            data = {"date": copy["date"], "score": copy["overallScore"], "checks": copy.get("checks")}
    # some results carry "checks": null
    checks = {c["name"]: c["score"] for c in data.get("checks") or []}
    return Scorecard(repo, data["date"], data["score"], checks)


def _scorecard_api(repo: str) -> dict | None:
    try:
        return fetch_json(f"{SCORECARD}/{repo}")
    except NotFound:
        return None


# ---- OSV -------------------------------------------------------------------


def purl(system: str, name: str, version: str) -> str:
    if system == "npm":
        return f"pkg:npm/{name.replace('@', '%40', 1) if name.startswith('@') else name}@{version}"
    return f"pkg:pypi/{name.lower()}@{version}"


def osv_ids(purls: list[str], chunk: int = 500) -> dict[str, list[str]]:
    """Vulnerability ids per purl, following OSV's per-query pagination."""
    out: dict[str, list[str]] = {}
    for start in range(0, len(purls), chunk):
        batch = purls[start : start + chunk]
        queries = [{"package": {"purl": p}} for p in batch]
        data = fetch_json(f"{OSV}/querybatch", body={"queries": queries})
        for p, res in zip(batch, data.get("results", [])):
            ids = [v["id"] for v in res.get("vulns", [])]
            token = res.get("next_page_token")
            while token:
                more = fetch_json(
                    f"{OSV}/querybatch",
                    body={"queries": [{"package": {"purl": p}, "page_token": token}]},
                )["results"][0]
                ids += [v["id"] for v in more.get("vulns", [])]
                token = more.get("next_page_token")
            out[p] = ids
    return out


@dataclass
class Vuln:
    id: str
    aliases: list[str]
    withdrawn: bool
    severity: str  # GHSA label like HIGH when present, else ""
    published: str


def vuln(vid: str) -> Vuln:
    d = fetch_json(f"{OSV}/vulns/{vid}")
    sev = (d.get("database_specific") or {}).get("severity", "") or ""
    return Vuln(vid, d.get("aliases", []), bool(d.get("withdrawn")), sev.upper(), d.get("published", ""))
