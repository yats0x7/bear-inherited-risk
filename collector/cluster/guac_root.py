"""Answer the study's question for one package using only GUAC's GraphQL:
which of its dependencies have a low Scorecard score?

    python3 guac_root.py pypi flask

Three hops in the graph: IsDependency -> HasSourceAt -> CertifyScorecard.
"""
import json
import sys
import time
import urllib.request

URL = "http://graphql:8080/query"
ECO, NAME = sys.argv[1], sys.argv[2]


def gql(query, variables):
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        return json.load(r)["data"]


start = time.time()
namespace, name = "pkg", NAME
if NAME.startswith("@"):
    scope, name = NAME.split("/", 1)
    namespace = "pkg/" + scope
deps = gql("""query($ns: String!, $n: String!) {
  IsDependency(isDependencySpec: {package: {type: "guac", namespace: $ns, name: $n}}) {
    dependencyPackage { type namespaces { namespace names { name versions { id version } } } }
  }}""", {"ns": namespace, "n": name})["IsDependency"]

rows = []
for d in deps:
    p = d["dependencyPackage"]
    ns = p["namespaces"][0]
    full = (ns["namespace"] + "/" if ns["namespace"] else "") + ns["names"][0]["name"]
    version = ns["names"][0]["versions"][0]
    if p["type"] != ECO or full == NAME:
        continue
    links = gql("""query($id: ID!) { HasSourceAt(hasSourceAtSpec: {package: {id: $id}}) {
        source { namespaces { namespace names { name } } } } }""", {"id": version["id"]})["HasSourceAt"]
    repo = score = None
    if links:
        s = links[0]["source"]["namespaces"][0]
        repo = s["namespace"] + "/" + s["names"][0]["name"]
        cards = gql("""query($ns: String!, $n: String!) {
          scorecards(scorecardSpec: {source: {namespace: $ns, name: $n}}) { scorecard { aggregateScore } } }""",
                    {"ns": s["namespace"], "n": s["names"][0]["name"]})["scorecards"]
        if cards:
            score = cards[0]["scorecard"]["aggregateScore"]
    rows.append((full, version["version"], repo, score))

rows.sort(key=lambda r: (r[3] is None, r[3] or 0))
for full, version, repo, score in rows:
    print(f"  {'none' if score is None else format(score, '.1f'):>5}  {full} {version}  {repo or '(no repository)'}")
low = sum(1 for r in rows if r[3] is not None and r[3] < 5.0)
print(f"{ECO} {NAME}: {len(rows)} dependencies, {low} below 5.0, "
      f"{sum(r[3] is None for r in rows)} without a score  ({time.time() - start:.0f} s)")
