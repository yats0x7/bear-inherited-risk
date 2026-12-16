"""Tiny version of the BEAR mentorship pipeline, standard library only.

For one PyPI package version it:
  1. gets the resolved dependency tree from deps.dev
  2. maps every package to its source repository (deps.dev)
  3. reads that repository's OpenSSF Scorecard result (deps.dev copy)
  4. asks OSV for known vulnerabilities in each package version

Usage:  python3 mini_pipeline.py requests 2.31.0
"""
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

DEPS = "https://api.deps.dev/v3"
OSV = "https://api.osv.dev/v1/querybatch"


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError:
        return None


def quote(s):
    return urllib.parse.quote(s, safe="")


def dependency_nodes(name, version):
    url = f"{DEPS}/systems/pypi/packages/{quote(name)}/versions/{quote(version)}:dependencies"
    data = get(url)
    if data is None:
        sys.exit(f"deps.dev has no dependency graph for {name} {version}")
    return [(n["versionKey"]["name"], n["versionKey"]["version"], n["relation"])
            for n in data["nodes"]]


def source_repo(name, version):
    data = get(f"{DEPS}/systems/pypi/packages/{quote(name)}/versions/{quote(version)}")
    if not data:
        return None
    projects = data.get("relatedProjects", [])
    # Prefer the repository deps.dev marks as the source; fall back to any.
    projects.sort(key=lambda p: p.get("relationType") != "SOURCE_REPO")
    return projects[0]["projectKey"]["id"] if projects else None


def scorecard(repo):
    data = get(f"{DEPS}/projects/{quote(repo)}")
    if not data or "scorecard" not in data:
        return None
    sc = data["scorecard"]
    failing = sorted(c["name"] for c in sc["checks"] if 0 <= c.get("score", -1) <= 3)
    return sc["overallScore"], failing


def osv_vulns(nodes):
    body = {"queries": [{"package": {"ecosystem": "PyPI", "name": n}, "version": v}
                        for n, v, _ in nodes]}
    req = urllib.request.Request(OSV, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        results = json.load(r)["results"]
    return [[v["id"] for v in res.get("vulns", [])] for res in results]


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    nodes = dependency_nodes(sys.argv[1], sys.argv[2])
    vulns = osv_vulns(nodes)
    print(f"{'relation':9} {'package':28} {'score':>5}  {'vulns':>5}  repo / weakest checks")
    for (name, version, relation), ids in zip(nodes, vulns):
        repo = source_repo(name, version)
        sc = scorecard(repo) if repo else None
        score = f"{sc[0]:.1f}" if sc else "none"
        print(f"{relation:9} {name + ' ' + version:28} {score:>5}  {len(ids):>5}  {repo or 'no repo found'}")
        if sc and sc[1]:
            print(f"{'':51}low: {', '.join(sc[1])}")


if __name__ == "__main__":
    main()
