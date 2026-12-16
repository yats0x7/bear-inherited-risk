"""Enrich one popularity band and tag its roots with the global rank + band name.

The cluster writes data/resolved-bands/<eco>-<band>.jsonl.gz. This copies that into
the layout enrich.py expects (data/resolved-<eco>-<band>/<eco>.jsonl.gz), runs enrich,
then rewrites each root's rank to its GLOBAL rank (band-local rank + from_rank - 1,
from data/bands-manifest.json) and adds a "band" field. Output: snapshot-<eco>-<band>pm.

Usage:  python3 enrich_band.py <eco> <band>      e.g. python3 enrich_band.py cargo deep
"""
import gzip, json, os, shutil, subprocess, sys

eco, band = sys.argv[1], sys.argv[2]
tag = f"{eco}-{band}"
src = f"data/resolved-bands/{tag}.jsonl.gz"
assert os.path.exists(src), f"missing {src}"
os.makedirs(f"data/resolved-{tag}", exist_ok=True)
shutil.copy(src, f"data/resolved-{tag}/{eco}.jsonl.gz")

subprocess.run([sys.executable, "enrich.py", tag], check=True)

from_rank = json.load(open("data/bands-manifest.json"))[eco][band]["from_rank"]
snap = f"data/snapshot-{tag}pm"
path = f"{snap}/roots.jsonl.gz"
rows = []
with gzip.open(path, "rt") as f:
    for r in map(json.loads, f):
        r["rank"] = from_rank + (r["rank"] - 1)   # band-local -> global
        r["band"] = band
        rows.append(r)
with gzip.open(path, "wt") as f:
    for r in rows:
        f.write(json.dumps(r, sort_keys=True) + "\n")
print(f"{tag}: {len(rows)} roots, global ranks {rows[0]['rank']}..{rows[-1]['rank']}, band={band}")
