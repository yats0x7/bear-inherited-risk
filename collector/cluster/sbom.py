"""Build one Syft SBOM (SPDX JSON) per resolved root, from its lockfile.

Reads  /out/<eco>/locks/<n>/        (written by resolve.py)
Writes /out/<eco>/sbom/<n>.spdx.json
       /out/<eco>/sbom.jsonl        one line per root: the packages Syft found

Syft is downloaded from its GitHub release and checked against the release
checksum before it is used.

Usage:  python3 sbom.py pypi|npm|cargo [workers]
"""
import concurrent.futures
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import urllib.request

SYFT_VERSION = "1.57.2"
BASE = f"https://github.com/anchore/syft/releases/download/v{SYFT_VERSION}/"
TARBALL = f"syft_{SYFT_VERSION}_linux_amd64.tar.gz"
ECO = sys.argv[1]
WORKERS = int(sys.argv[2]) if len(sys.argv) > 2 else 8
OUT = f"/out/{ECO}"
SYFT = "/out/bin/syft"


def install_syft():
    if os.path.exists(SYFT):
        return
    data = urllib.request.urlopen(BASE + TARBALL, timeout=300).read()
    sums = urllib.request.urlopen(BASE + f"syft_{SYFT_VERSION}_checksums.txt", timeout=60).read().decode()
    want = [line.split()[0] for line in sums.splitlines() if line.endswith(TARBALL)][0]
    if hashlib.sha256(data).hexdigest() != want:
        raise SystemExit("syft download does not match its checksum")
    os.makedirs(os.path.dirname(SYFT), exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        with open(SYFT + ".tmp", "wb") as f:
            f.write(tar.extractfile("syft").read())
    os.chmod(SYFT + ".tmp", 0o755)
    os.replace(SYFT + ".tmp", SYFT)


def one(row):
    n = row["n"]
    lock = os.path.join(OUT, "locks", str(n))
    target = os.path.join(OUT, "sbom", f"{n}.spdx.json")
    out = {"n": n, "name": row["name"], "version": row["version"], "packages": None, "error": None}
    p = subprocess.run([SYFT, f"dir:{lock}", "-q", "-o", f"spdx-json={target}",
                        "--source-name", row["name"], "--source-version", row["version"]],
                       capture_output=True, text=True, timeout=600,
                       env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"})
    if p.returncode != 0:
        out["error"] = (p.stderr.strip().splitlines() or ["syft failed"])[-1][:300]
        return out
    with open(target) as f:
        doc = json.load(f)
    found = set()
    for pkg in doc.get("packages", []):
        purls = [r["referenceLocator"] for r in pkg.get("externalRefs", []) if r.get("referenceType") == "purl"]
        if purls:
            found.add((pkg["name"], pkg.get("versionInfo", "")))
    out["packages"] = sorted(found)
    return out


def main():
    install_syft()
    os.makedirs(os.path.join(OUT, "sbom"), exist_ok=True)
    with open(os.path.join(OUT, "resolved.jsonl")) as f:
        rows = [r for r in map(json.loads, f) if r["packages"] is not None]
    done = 0
    with open(os.path.join(OUT, "sbom.jsonl"), "w") as out, \
            concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        for row in pool.map(one, rows):
            out.write(json.dumps(row) + "\n")
            done += 1
            if done % 500 == 0:
                print(f"{ECO}: {done}/{len(rows)}", flush=True)
    print(f"{ECO}: finished {done}", flush=True)


if __name__ == "__main__":
    main()
