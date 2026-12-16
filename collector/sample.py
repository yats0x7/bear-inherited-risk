"""Pick the packages to study: the most downloaded packages in each ecosystem.

Writes data/sample-<N>.json. Usage:  python3 sample.py 2000
                                       python3 sample.py 10000 rubygems go   (other ecosystems)
"""
import datetime
import json
import re
import sys
import time
import urllib.request

UA = {"User-Agent": "scorecard-dependency-risk-study"}


def fetch(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode()


def pypi(n):
    url = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
    data = json.loads(fetch(url))
    return url, data["last_update"], [r["project"] for r in data["rows"][:n]]


def npm(n):
    meta = json.loads(fetch("https://unpkg.com/npm-high-impact/package.json"))
    url = f"https://unpkg.com/npm-high-impact@{meta['version']}/lib/top-download.js"
    names = re.findall(r"^\s*'([^']+)',?\s*$", fetch(url), flags=re.M)
    return url, meta["version"], names[:n]


def cargo(n):
    url = "https://crates.io/api/v1/crates?sort=downloads&per_page=100&page="
    names, page = [], 1
    while len(names) < n:
        names += [c["id"] for c in json.loads(fetch(url + str(page)))["crates"]]
        page += 1
        time.sleep(1)   # crates.io asks for at most one request per second
    return url, "live", names[:n]


def ecosystems(registry, sort):
    """Top packages of a registry from packages.ecosyste.ms."""
    url = f"https://packages.ecosyste.ms/api/v1/registries/{registry}/packages?sort={sort}&order=desc&per_page=1000&page="

    def top(n):
        names, page = [], 1
        while len(names) < n:
            for attempt in range(6):
                try:
                    rows = json.loads(fetch(url + str(page)))
                    break
                except Exception:       # the service limits requests; wait and retry
                    time.sleep(30 * (attempt + 1))
            else:
                raise SystemExit(f"{registry}: page {page} keeps failing")
            if not rows:
                break
            names += [r["name"] for r in rows]
            page += 1
            time.sleep(2)
        return url, datetime.date.today().isoformat(), names[:n]
    return top


# RubyGems has download counts like the first three. Go has none: the module
# proxy does not publish them. So Go is ranked by how many repositories depend
# on the module, which is not the same thing. Keep that in mind when comparing.
SOURCES = {"pypi": pypi, "npm": npm, "cargo": cargo,
           "rubygems": ecosystems("rubygems.org", "downloads"),
           "go": ecosystems("proxy.golang.org", "dependent_repos_count")}


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    wanted = sys.argv[2:] or ["pypi", "npm", "cargo"]
    name = f"data/sample-{n}.json" if not sys.argv[2:] else f"data/sample-{n}-{'-'.join(wanted)}.json"
    out = {"retrieved": datetime.date.today().isoformat(), "size_per_ecosystem": n, "ecosystems": {}}
    for eco in wanted:
        source, source_version, names = SOURCES[eco](n)
        out["ecosystems"][eco] = {"source": source, "source_version": source_version, "packages": names}
        print(eco, len(names), names[:5])
    with open(name, "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
