"""Stitch several per-band data files into one site/data.json.

Each input is the output of build.py for one snapshot (one popularity band). The
first file is the base (the top band, ranks 1-10k, the numbers already published);
the rest are mid / tail / deep bands. For every ecosystem we:
  - build ONE package list across all bands (dedup by name+version) and remap pids
  - concatenate all roots (each already carries its global rank and band tag)
  - concatenate all scatter points (pids remapped)
  - keep the base (top) band's headline stats at the eco's top level, unchanged
  - add eco["bands"][band] = that band's own stats, for the head-vs-tail comparison

Usage:  python3 site/merge_bands.py data-top.json data-pypi-mid.json ...   (-> site/data.json)
"""
import collections, json, os, sys

files = [json.load(open(p)) for p in sys.argv[1:]]
base = files[0]
out = {k: base[k] for k in ("snapshot", "checks", "well", "low", "min_deps")}
out["eco"] = {}
# per-band stat fields to carry into eco["bands"][band]
STAT = ("low_any", "low_any_well", "vuln_any", "unscored_any", "top10_reach",
        "spearman", "scored_roots", "analysed", "resolved", "low_repos", "lift")

ecos = []
for f in files:
    for e in f["eco"]:
        if e not in ecos:
            ecos.append(e)

for eco in ecos:
    blocks = [(f, f["eco"][eco]) for f in files if eco in f["eco"]]
    packages, pindex = [], {}

    def remap(file_block_pid):
        blk, pid = file_block_pid
        name, version = blk["packages"][pid][0], blk["packages"][pid][1]
        key = (name, version)
        if key not in pindex:
            pindex[key] = len(packages)
            packages.append(blk["packages"][pid])
        return pindex[key]

    roots, scatter, bands = [], [], {}
    for f, blk in blocks:
        band = blk["roots"][0][3] if blk["roots"] else "top"
        for r in blk["roots"]:
            roots.append([remap((blk, r[0])), r[1], [remap((blk, p)) for p in r[2]], r[3]])
        for x, y, pid in blk["scatter"]:
            scatter.append([x, y, remap((blk, pid))])
        bst = {k: blk[k] for k in STAT if k in blk}
        bst["weak"] = [[remap((blk, pid)), n] for pid, n in blk.get("weak", [])]
        bst["scatter"] = [[x, y, remap((blk, pid))] for x, y, pid in blk["scatter"]]
        bands[band] = bst

    top = dict(base["eco"][eco]) if eco in base["eco"] else dict(blocks[0][1])
    top["packages"] = packages
    top["roots"] = sorted(roots, key=lambda r: r[1])
    top["scatter"] = scatter
    top["bands"] = bands
    # remap the top-level weak list (pointed into the base file's package index)
    src = base["eco"].get(eco) or blocks[0][1]
    top["weak"] = [[remap((src, pid)), n] for pid, n in src.get("weak", [])]
    out["eco"][eco] = top
    print(eco, "bands", list(bands), "packages", len(packages), "roots", len(roots))

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data.json"), "w") as f:
    json.dump(out, f, separators=(",", ":"))
print("wrote site/data.json")
