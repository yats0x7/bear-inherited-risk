"""Join the package-manager resolutions from the cluster with repos, scores and OSV.

Reads  data/resolved-<N>/<eco>.jsonl.gz     (output of cluster/resolve.py)
Writes data/snapshot-<N>pm/               (same layout as collect.py, so analyze.py works on it)

The dependency lists come from pip (uv), npm and cargo. deps.dev is used only to
find each package's source repository.

Usage:  python3 enrich.py 10000
"""
import datetime
import gzip
import json
import os
import re
import sys

from collect import DEPS, get, osv, pmap, quote, scorecard

TAG = sys.argv[1] if len(sys.argv) > 1 else "10000"
SRC = f"data/resolved-{TAG}"
OUT = f"data/snapshot-{TAG}pm"
# every ecosystem that has a resolver file in the folder
ECOSYSTEMS = [e for e in ("pypi", "npm", "cargo", "rubygems", "go") if os.path.exists(f"{SRC}/{e}.jsonl.gz")]


def repos_in(data):
    return [p["projectKey"]["id"] for p in (data or {}).get("relatedProjects", [])
            if p.get("relationType") == "SOURCE_REPO"]


def go_repo(module):
    """Guess a Go module's repository from its path, for the common hosts.
    deps.dev often has no source repo for golang.org/x and k8s.io modules, and
    those are among the most depended-on, so leaving them unresolved would throw
    the Go numbers off. Only well-known hosts; anything else returns None.
    Verified against api.scorecard.dev in LOG entry 21."""
    parts = module.split("/")
    host = parts[0]
    if host in ("github.com", "gitlab.com", "bitbucket.org") and len(parts) >= 3:
        return "/".join(parts[:3])
    if host == "golang.org" and len(parts) >= 3 and parts[1] == "x":
        return f"github.com/golang/{parts[2]}"
    if host == "k8s.io" and len(parts) >= 2:
        return f"github.com/kubernetes/{parts[1]}"
    if host == "sigs.k8s.io" and len(parts) >= 2:
        return f"github.com/kubernetes-sigs/{parts[1]}"
    if host == "gopkg.in" and len(parts) == 2:              # gopkg.in/yaml.v3 -> go-yaml/yaml
        name = parts[1].rsplit(".", 1)[0]
        return f"github.com/go-{name}/{name}"
    if host == "gopkg.in" and len(parts) == 3:              # gopkg.in/user/pkg.v2 -> user/pkg
        return f"github.com/{parts[1]}/{parts[2].rsplit('.', 1)[0]}"
    return {"google.golang.org/grpc": "github.com/grpc/grpc-go",
            "google.golang.org/protobuf": "github.com/protocolbuffers/protobuf-go"}.get(module)


def from_url(url):
    """github.com/owner/repo out of a project URL, or None."""
    if not url:
        return None
    m = re.search(r"(github\.com|gitlab\.com|bitbucket\.org)[:/]+([^/]+)/([^/#?]+)", url)
    if not m:
        return None
    return f"{m.group(1)}/{m.group(2)}/{m.group(3).removesuffix('.git')}"


def rubygems_repo(name):
    """deps.dev often has no repo for a gem, but rubygems.org publishes
    source_code_uri / homepage_uri. Added in LOG entry 21."""
    d = get(f"https://rubygems.org/api/v1/gems/{quote(name)}.json")
    if not d:
        return None
    return from_url(d.get("source_code_uri")) or from_url(d.get("homepage_uri"))


def cargo_repo(name):
    """crates.io carries a repository / homepage field deps.dev sometimes lacks.
    About a fifth of the crates deps.dev has no repo for are recovered this way."""
    d = get(f"https://crates.io/api/v1/crates/{quote(name)}")
    if not d:
        return None
    crate = d.get("crate") or {}
    return from_url(crate.get("repository")) or from_url(crate.get("homepage"))


def source_repo(key):
    """Repo of this exact version. deps.dev may not know a very new version yet,
    then take the repo of the newest version it does know."""
    eco, name, version = key
    base = f"{DEPS}/systems/{eco}/packages/{quote(name)}"
    found = repos_in(get(f"{base}/versions/{quote(version)}"))
    if found:
        return found[0]
    pkg = get(base)
    if not pkg:
        if eco == "go":
            return go_repo(name)
        if eco == "rubygems":
            return rubygems_repo(name)
        if eco == "cargo":
            return cargo_repo(name)
        return None
    versions = sorted((v for v in pkg["versions"] if v.get("publishedAt")),
                      key=lambda v: v["publishedAt"], reverse=True)
    for v in versions[:3]:
        found = repos_in(get(f"{base}/versions/{quote(v['versionKey']['version'])}"))
        if found:
            return found[0]
    if eco == "go":
        return go_repo(name)
    if eco == "rubygems":
        return rubygems_repo(name)
    if eco == "cargo":
        return cargo_repo(name)
    return None


def main():
    os.makedirs(OUT, exist_ok=True)
    roots = []
    for eco in ECOSYSTEMS:
        with gzip.open(f"{SRC}/{eco}.jsonl.gz", "rt") as f:
            for row in map(json.loads, f):
                root = {"eco": eco, "rank": row["n"] + 1, "name": row["name"],
                        "version": row["version"], "latest": row["version"],
                        "deps": [], "error": row["error"]}
                if row["packages"] is None or row["version"] == "-":
                    root["error"] = root["error"] or "root version not found in its own resolution"
                    root["version"] = None
                else:
                    for p in row["packages"]:
                        flag = p[2] if len(p) > 2 else False
                        if eco == "cargo" and flag:
                            continue        # not used on Linux
                        root["deps"].append({"name": p[0], "version": p[1], "optional": bool(flag)})
                roots.append(root)
    roots.sort(key=lambda r: (r["eco"], r["rank"]))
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
        with gzip.open(os.path.join(OUT, name + ".gz"), "wt") as f:
            for row in rows:
                f.write(json.dumps(row, sort_keys=True) + "\n")

    dump("roots.jsonl", roots)
    dump("packages.jsonl", [{"eco": e, "name": n, "version": v, "repo": repo_of[(e, n, v)],
                             "vulns": vulns[(e, n, v)]} for e, n, v in keys])
    dump("repos.jsonl", cards)
    with open(os.path.join(OUT, "meta.json"), "w") as f:
        json.dump({"collected": datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z",
                   "dependencies_from": "pip (uv), npm, cargo on the cluster", "sample": TAG}, f, indent=1)


if __name__ == "__main__":
    main()
