"""Put the study's repository links and Scorecard results into GUAC.

The SBOMs give GUAC packages and dependencies. This adds, through GraphQL:
  HasSourceAt       package version -> source repository
  CertifyScorecard  source repository -> Scorecard result (all check scores)

Reads packages.jsonl.gz and repos.jsonl.gz of a snapshot from the folder given.
Usage (inside the cluster):  python3 guac_load.py /out/guac-in
"""
import gzip
import json
import sys
import urllib.request

URL = "http://graphql:8080/query"
DIR = sys.argv[1]
META = {"origin": "scorecard-dependency-risk", "collector": "guac_load.py", "documentRef": "snapshot-10000pm"}


def gql(query, variables):
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        out = json.load(r)
    if out.get("errors"):
        raise SystemExit(json.dumps(out["errors"])[:600])
    return out["data"]


def load(name):
    with gzip.open(f"{DIR}/{name}.jsonl.gz", "rt") as f:
        return [json.loads(line) for line in f]


def source(repo):
    host, owner, name = repo.split("/", 2)
    return {"sourceInput": {"type": "git", "namespace": f"{host}/{owner}", "name": name}}


def package(p):
    namespace, name = "", p["name"]
    if p["eco"] == "npm" and name.startswith("@"):
        namespace, name = name.split("/", 1)
    return {"packageInput": {"type": p["eco"], "namespace": namespace, "name": name, "version": p["version"]}}


def batches(rows, size=500):
    for i in range(0, len(rows), size):
        yield rows[i:i + size]


def main():
    repos = [r for r in load("repos") if r["repo"].count("/") == 2]
    packages = [p for p in load("packages") if p["repo"] and p["repo"].count("/") == 2]

    for part in batches(repos):
        gql("mutation($s: [IDorSourceInput!]!) { ingestSources(sources: $s) { sourceNameID } }",
            {"s": [source(r["repo"]) for r in part]})
    print("sources", len(repos), flush=True)

    scored = [r for r in repos if r["score"] is not None]
    for part in batches(scored):
        cards = [{"checks": [{"check": k, "score": v} for k, v in sorted(r["checks"].items())],
                  "aggregateScore": r["score"],
                  "timeScanned": (r["date"] or "1970-01-01")[:10] + "T00:00:00Z",
                  "scorecardVersion": r["source"] or "", "scorecardCommit": "", **META} for r in part]
        gql("mutation($s: [IDorSourceInput!]!, $c: [ScorecardInputSpec!]!) { ingestScorecards(sources: $s, scorecards: $c) }",
            {"s": [source(r["repo"]) for r in part], "c": cards})
    print("scorecards", len(scored), flush=True)

    for part in batches(packages):
        pkgs = [package(p) for p in part]
        gql("mutation($p: [IDorPkgInput!]!) { ingestPackages(pkgs: $p) { packageVersionID } }", {"p": pkgs})
        links = [{"knownSince": "2026-12-05T00:00:00Z", "justification": "source repository from deps.dev", **META}
                 for _ in part]
        gql("""mutation($p: [IDorPkgInput!]!, $s: [IDorSourceInput!]!, $h: [HasSourceAtInputSpec!]!) {
                 ingestHasSourceAts(pkgs: $p, pkgMatchType: {pkg: SPECIFIC_VERSION}, sources: $s, hasSourceAts: $h) }""",
            {"p": pkgs, "s": [source(p["repo"]) for p in part], "h": links})
    print("package to source links", len(packages), flush=True)


if __name__ == "__main__":
    main()
