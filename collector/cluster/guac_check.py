"""Ask GUAC (GraphQL) how many sampled packages depend on a package, to compare
with the count from my own files. Run inside the cluster, e.g. in the reader pod:

    python3 guac_check.py pypi six npm debug cargo quote

Every sampled package is a top-level SBOM, which GUAC stores with type "guac".
"""
import json
import sys
import urllib.request

URL = "http://graphql:8080/query"
QUERY = """query($t: String!, $n: String!) {
  IsDependency(isDependencySpec: {dependencyPackage: {type: $t, name: $n}}) {
    package { type namespaces { namespace names { name } } }
  }
}"""


def dependents(eco, name):
    body = json.dumps({"query": QUERY, "variables": {"t": eco, "n": name}}).encode()
    req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        edges = json.load(r)["data"]["IsDependency"]
    roots = {(ns["namespace"], nm["name"]) for e in edges if e["package"]["type"] == "guac"
             for ns in e["package"]["namespaces"] for nm in ns["names"]}
    roots.discard(("pkg", name))     # the package's own SBOM lists itself
    return len(roots), len(edges)


if __name__ == "__main__":
    args = sys.argv[1:]
    for eco, name in zip(args[::2], args[1::2]):
        roots, edges = dependents(eco, name)
        print(f"{eco} {name}: {roots} sampled packages depend on it ({edges} edges in the graph)")
