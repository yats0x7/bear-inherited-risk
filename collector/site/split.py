"""Split the merged data.json into small per-ecosystem files.

The whole dataset is tens of MB and the cloudflared tunnel truncates anything
multi-MB, which left the page blank. Instead write:
  site/out/index.json         tiny: meta + a per-ecosystem summary for the
                              cross-ecosystem comparison (no big arrays)
  site/out/eco-<name>.json.gz the full block for one ecosystem, gzipped,
                              fetched only when that ecosystem is opened
Usage:  python3 site/split.py            (reads site/data.json)
"""
import gzip, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
d = json.load(open(os.path.join(HERE, "data.json")))
out = os.path.join(HERE, "out")
os.makedirs(out, exist_ok=True)
for f in os.listdir(out):
    os.remove(os.path.join(out, f))

SUMMARY = ("low_any", "spearman", "top10_reach", "scored_roots", "resolved")
index = {k: d[k] for k in ("snapshot", "checks", "well", "low", "min_deps")}
index["ecos"] = list(d["eco"])
index["summary"] = {}
for eco, e in d["eco"].items():
    index["summary"][eco] = {k: e[k] for k in SUMMARY}
    if e.get("bands") and len(e["bands"]) > 1:
        e.pop("scatter", None)          # multi-band ecos draw from bands[b].scatter
    with gzip.open(os.path.join(out, f"eco-{eco}.json.gz"), "wt") as f:
        json.dump(e, f, separators=(",", ":"))
    print(eco, "->", os.path.getsize(os.path.join(out, f"eco-{eco}.json.gz")), "bytes gz")
json.dump(index, open(os.path.join(out, "index.json"), "w"), separators=(",", ":"))
print("index.json", os.path.getsize(os.path.join(out, "index.json")), "bytes")
