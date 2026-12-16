"""Collect the data for every package in data/sample.json.

For each root package (latest default version):
  1. dependency graph resolved by deps.dev
  2. source repository of every package in the graph (deps.dev)
  3. Scorecard result of every repository (api.scorecard.dev, deps.dev copy as fallback)
  4. known vulnerabilities of every package version (OSV)

Every HTTP response is cached in data/cache, so a rerun is cheap and gives the
same answer. Reads data/sample-<N>.json, writes data/snapshot-<N>/.
Usage:  python3 collect.py 2000
"""
import collections
import concurrent.futures
import datetime
import hashlib
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

DEPS = "https://api.deps.dev/v3"
SCORECARD = "https://api.scorecard.dev/projects/"
OSV = "https://api.osv.dev/v1/querybatch"
OSV_ECOSYSTEM = {"pypi": "PyPI", "npm": "npm", "cargo": "crates.io", "rubygems": "RubyGems", "go": "Go"}
CACHE = "data/cache"
TAG = sys.argv[1] if len(sys.argv) > 1 else "2000"
OUT = f"data/snapshot-{TAG}"
UA = {"User-Agent": "scorecard-dependency-risk-study"}
MAX_LAG_DAYS = 180


def quote(s):
    return urllib.parse.quote(s, safe="")


def get(url):
    """GET a JSON document. Returns None for 404. Cached on disk."""
    # some package names carry non-ASCII characters (e.g. a gem named with "§");
    # percent-encode anything that is not a URL-structural character so the
    # request can be ASCII-encoded, without disturbing an already-built URL.
    url = urllib.parse.quote(url, safe=":/?&=%#+@,;~!$*()[]'")
    path = os.path.join(CACHE, hashlib.sha256(url.encode()).hexdigest() + ".json")
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    for attempt in range(6):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                data = json.load(r)
            break
        except urllib.error.HTTPError as e:
            # client errors won't change on retry; treat as "no such document"
            # (e.g. rubygems.org returns 400 for some odd gem names)
            if e.code in (400, 403, 404, 410, 422):
                data = None
                break
            if attempt == 5:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError,
                socket.timeout, OSError, json.JSONDecodeError):
            # socket.timeout is not a TimeoutError on Python 3.9, so name it
            if attempt == 5:
                raise
        time.sleep(2 ** attempt)
    # write then rename, so a parallel reader never sees a half-written file
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)
    return data


def pmap(fn, items, workers=24):
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        return list(pool.map(fn, items))


def resolve_root(item):
    eco, rank, name = item
    root = {"eco": eco, "rank": rank, "name": name, "version": None, "deps": [], "error": None}
    pkg = get(f"{DEPS}/systems/{eco}/packages/{quote(name)}")
    if not pkg:
        root["error"] = "package not found in deps.dev"
        return root
    default = [v for v in pkg["versions"] if v.get("isDefault")]
    if not default:
        root["error"] = "no default version"
        return root
    root["name"] = default[0]["versionKey"]["name"]
    root["latest"] = latest = default[0]["versionKey"]["version"]
    # deps.dev has not always resolved the newest release yet. Take the newest
    # release that has a resolved graph, but only if it came out at most
    # MAX_LAG_DAYS before the default one. Older than that is not "current".
    cutoff = default[0].get("publishedAt") or ""
    floor = ""
    if cutoff:
        floor = (datetime.datetime.fromisoformat(cutoff[:19])
                 - datetime.timedelta(days=MAX_LAG_DAYS)).isoformat()
    older = sorted((v for v in pkg["versions"]
                    if not v.get("isDeprecated") and v.get("publishedAt")
                    and floor <= v["publishedAt"][:19] and v["publishedAt"] < cutoff),
                   key=lambda v: v["publishedAt"], reverse=True)
    graph = None
    for version in [latest] + [v["versionKey"]["version"] for v in older[:40]]:
        graph = get(f"{DEPS}/systems/{eco}/packages/{quote(name)}/versions/{quote(version)}:dependencies")
        if graph and graph.get("nodes"):
            root["version"] = version
            break
    else:
        root["error"] = "no dependency graph"
        if graph and graph.get("error"):
            root["error"] += ": " + graph["error"]
        return root
    if graph.get("error"):
        root["graph_error"] = graph["error"]
    # depth = shortest distance from the root in the resolved graph
    children = collections.defaultdict(list)
    for e in graph.get("edges", []):
        children[e["fromNode"]].append(e["toNode"])
    depth, queue = {0: 0}, collections.deque([0])
    while queue:
        n = queue.popleft()
        for c in children[n]:
            if c not in depth:
                depth[c] = depth[n] + 1
                queue.append(c)
    for i, node in enumerate(graph["nodes"]):
        if i == 0:
            continue
        key = node["versionKey"]
        root["deps"].append({"name": key["name"], "version": key["version"],
                             "relation": node.get("relation"), "depth": depth.get(i)})
    return root


def source_repo(key):
    eco, name, version = key
    data = get(f"{DEPS}/systems/{eco}/packages/{quote(name)}/versions/{quote(version)}")
    repos = [p["projectKey"]["id"] for p in (data or {}).get("relatedProjects", [])
             if p.get("relationType") == "SOURCE_REPO"]
    return repos[0] if repos else None


def scorecard(repo):
    """Scorecard result for a repository, with where it came from."""
    data = get(SCORECARD + repo)
    if data and data.get("checks"):
        return {"repo": repo, "source": "api.scorecard.dev", "date": data.get("date"),
                "score": data.get("score"),
                "checks": {c["name"]: c["score"] for c in data["checks"]}}
    data = get(f"{DEPS}/projects/{quote(repo)}")
    sc = (data or {}).get("scorecard")
    if sc and sc.get("checks"):
        return {"repo": repo, "source": "deps.dev", "date": sc.get("date"),
                "score": sc.get("overallScore"),
                "checks": {c["name"]: c.get("score", -1) for c in sc["checks"]}}
    return {"repo": repo, "source": None, "date": None, "score": None, "checks": {}}


def osv(keys):
    """Known vulnerability ids for each (eco, name, version). Cached per batch."""
    result = {}
    for i in range(0, len(keys), 500):
        batch = keys[i:i + 500]
        body = json.dumps({"queries": [
            {"package": {"ecosystem": OSV_ECOSYSTEM[e], "name": n}, "version": v}
            for e, n, v in batch]}).encode()
        path = os.path.join(CACHE, "osv-" + hashlib.sha256(body).hexdigest() + ".json")
        if os.path.exists(path):
            with open(path) as f:
                data = json.load(f)
        else:
            req = urllib.request.Request(OSV, data=body, headers={"Content-Type": "application/json", **UA})
            with urllib.request.urlopen(req, timeout=120) as r:
                data = json.load(r)
            with open(path, "w") as f:
                json.dump(data, f)
        for key, res in zip(batch, data["results"]):
            result[key] = sorted(v["id"] for v in res.get("vulns", []))
    return result


def main():
    os.makedirs(CACHE, exist_ok=True)
    os.makedirs(OUT, exist_ok=True)
    with open(f"data/sample-{TAG}.json") as f:
        sample = json.load(f)
    items = [(eco, rank, name) for eco, d in sample["ecosystems"].items()
             for rank, name in enumerate(d["packages"], 1)]

    roots = pmap(resolve_root, items)
    print("roots resolved:", sum(r["error"] is None for r in roots), "of", len(roots))

    keys = sorted({(r["eco"], r["name"], r["version"]) for r in roots if r["version"]} |
                  {(r["eco"], d["name"], d["version"]) for r in roots for d in r["deps"]})
    repo_of = dict(zip(keys, pmap(source_repo, keys)))
    print("package versions:", len(keys), " with a source repo:", sum(v is not None for v in repo_of.values()))

    repos = sorted({r for r in repo_of.values() if r})
    cards = pmap(scorecard, repos)
    print("repositories:", len(repos), " with a Scorecard result:", sum(c["score"] is not None for c in cards))

    vulns = osv(keys)
    print("package versions with a known vulnerability:", sum(bool(v) for v in vulns.values()))

    def dump(name, rows):
        with open(os.path.join(OUT, name), "w") as f:
            for row in rows:
                f.write(json.dumps(row, sort_keys=True) + "\n")

    dump("roots.jsonl", roots)
    dump("packages.jsonl", [{"eco": e, "name": n, "version": v, "repo": repo_of[(e, n, v)],
                             "vulns": vulns[(e, n, v)]} for e, n, v in keys])
    dump("repos.jsonl", cards)
    with open(os.path.join(OUT, "meta.json"), "w") as f:
        json.dump({"collected": datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z",
                   "sample": {"retrieved": sample["retrieved"], "size_per_ecosystem": sample["size_per_ecosystem"]}},
                  f, indent=1)


if __name__ == "__main__":
    main()
