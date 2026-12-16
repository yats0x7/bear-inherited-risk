"""Read the local GUAC graph and report inherited risk for what was ingested.

Joins three facts GUAC holds per package: its source repository (HasSourceAt),
that repository's Scorecard result, and OSV vulnerability certifications.

Usage:  python3 guac_report.py            (GUAC GraphQL on localhost:18080)
"""
import collections
import json
import statistics
import urllib.request

GQL = "http://localhost:18080/query"


def q(query):
    req = urllib.request.Request(GQL, data=json.dumps({"query": query}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.load(r)["data"]


def pkg_names(pkg):
    for ns in pkg["namespaces"]:
        for n in ns["names"]:
            full = f'{ns["namespace"]}/{n["name"]}' if ns["namespace"] else n["name"]
            yield pkg["type"], full


def src_key(src):
    ns = src["namespaces"][0]
    return f'{src["type"]}:{ns["namespace"]}/{ns["names"][0]["name"]}'


packages = set()
for p in q("{ packages(pkgSpec:{}){type namespaces{namespace names{name}}} }")["packages"]:
    if p["type"] in ("npm", "cargo"):
        packages.update(pkg_names(p))

repo_of = {}
for h in q("{ HasSourceAt(hasSourceAtSpec:{}){package{type namespaces{namespace names{name}}} "
           "source{type namespaces{namespace names{name}}}} }")["HasSourceAt"]:
    for key in pkg_names(h["package"]):
        repo_of[key] = src_key(h["source"])

# GUAC can hold several Scorecard records for one repository; keep one each.
score_of, checks_of = {}, {}
for s in q("{ scorecards(scorecardSpec:{}){source{type namespaces{namespace names{name}}} "
           "scorecard{aggregateScore checks{check score}}} }")["scorecards"]:
    key = src_key(s["source"])
    score_of[key] = s["scorecard"]["aggregateScore"]
    checks_of[key] = s["scorecard"]["checks"]
failing = collections.Counter(c["check"] for checks in checks_of.values()
                              for c in checks if 0 <= c["score"] <= 3)

vulns = collections.defaultdict(set)
for c in q("{ CertifyVuln(certifyVulnSpec:{}){package{type namespaces{namespace names{name}}} "
           "vulnerability{type vulnerabilityIDs{vulnerabilityID}}} }")["CertifyVuln"]:
    if c["vulnerability"]["type"] == "novuln":
        continue
    for key in pkg_names(c["package"]):
        vulns[key].update(v["vulnerabilityID"] for v in c["vulnerability"]["vulnerabilityIDs"])

for eco in ("npm", "cargo"):
    pk = sorted(k for k in packages if k[0] == eco)
    with_repo = [k for k in pk if k in repo_of]
    scored = [(score_of[repo_of[k]], k[1]) for k in with_repo if repo_of[k] in score_of]
    vulnerable = [k for k in pk if vulns.get(k)]
    print(f"\n== {eco}: {len(pk)} packages")
    print(f"   source repo known: {len(with_repo)}   Scorecard known: {len(scored)}   "
          f"no Scorecard: {len(pk) - len(scored)}")
    if scored:
        vals = [s for s, _ in scored]
        print(f"   score median {statistics.median(vals):.1f}, min {min(vals):.1f}, max {max(vals):.1f}; "
              f"below 5.0: {sum(v < 5 for v in vals)}")
        print("   lowest:", ", ".join(f"{n} {s:.1f}" for s, n in sorted(scored)[:6]))
    print(f"   with a known vulnerability: {len(vulnerable)}")
    for k in vulnerable[:8]:
        sc = score_of.get(repo_of.get(k, ""), None)
        print(f"     {k[1]:28} score {('%.1f' % sc) if sc is not None else 'none':>4}  {len(vulns[k])} advisories")

print(f"\nChecks scoring 0-3 most often, across {len(score_of)} scored repositories:")
for name, n in failing.most_common(8):
    print(f"   {n:4}  {name}")
