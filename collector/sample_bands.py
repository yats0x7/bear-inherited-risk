"""Draw popularity bands per ecosystem, to study inherited risk across the whole
popularity range, not only the top. Each band is ~10,000 packages at a rank range.

  top   ranks 1-10,000      (already collected as the main sample)
  mid   ranks 10,001-20,000
  deep  ranks 40,001-50,000 (only where the ranked list goes that deep)

PyPI and npm publish no ranking past ~15k, so they get top + a partial mid only.
Writes cluster/in-bands/<eco>-<band>.txt ("name -") and data/bands-manifest.json.
"""
import json, os, time
import sample

os.makedirs("cluster/in-bands", exist_ok=True)
BANDS = {"mid": (10000, 20000), "deep": (40000, 50000)}
manifest = {}


def write(eco, band, names, lo):
    path = f"cluster/in-bands/{eco}-{band}.txt"
    with open(path, "w") as f:
        f.writelines(f"{n} -\n" for n in names)
    manifest.setdefault(eco, {})[band] = {"from_rank": lo + 1, "count": len(names)}
    print(eco, band, len(names), "e.g.", names[:2])


def from_list(names, eco):
    for band, (lo, hi) in BANDS.items():
        chunk = names[lo:hi]
        if chunk:
            write(eco, band, chunk, lo)


def ecosystems_api(reg, sort, eco):
    for band, (lo, hi) in BANDS.items():
        names, page = [], lo // 1000 + 1
        while len(names) < (hi - lo):
            for a in range(6):
                try:
                    rows = json.loads(sample.fetch(
                        f"https://packages.ecosyste.ms/api/v1/registries/{reg}/packages?sort={sort}&order=desc&per_page=1000&page={page}"))
                    break
                except Exception:
                    time.sleep(10)
            else:
                break
            if not rows:
                break
            names += [r["name"] for r in rows]
            page += 1
            time.sleep(1)
        write(eco, band, [n for n in names if " " not in n][:hi - lo], lo)


def cargo_seek():
    base = "https://crates.io/api/v1/crates"
    q = "?sort=downloads&per_page=100"
    rank, bucket = 0, {b: [] for b in BANDS}
    while q and rank < 50000:
        for a in range(6):
            try:
                d = json.loads(sample.fetch(base + q)); break
            except Exception:
                time.sleep(3)
        else:
            break
        for c in d["crates"]:
            rank += 1
            for b, (lo, hi) in BANDS.items():
                if lo < rank <= hi:
                    bucket[b].append(c["id"])
        q = d.get("meta", {}).get("next_page")
        time.sleep(0.4)
    for b, (lo, hi) in BANDS.items():
        write("cargo", b, bucket[b], lo)


# PyPI and npm: only the top ~15k is ranked, so mid is partial and there is no deep
_, _, pypi_all = sample.pypi(15000)
from_list(pypi_all, "pypi")
_, _, npm_all = sample.npm(15916)
from_list(npm_all, "npm")
cargo_seek()
ecosystems_api("rubygems.org", "downloads", "rubygems")
ecosystems_api("proxy.golang.org", "dependent_repos_count", "go")

json.dump(manifest, open("data/bands-manifest.json", "w"), indent=1)
print("\nmanifest:", json.dumps(manifest, indent=1))
