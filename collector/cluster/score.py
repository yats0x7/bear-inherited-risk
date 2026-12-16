"""Run OpenSSF Scorecard on repositories that have no published result.

Reads  /in/unscored.txt             one repository per line, most depended-on first
Writes /out/scorecard/results.jsonl one line per repository:
       {repo, date, score, checks, scorecard_version, error}

Scorecard is downloaded from its GitHub release and checked against the release
checksum. A repository that already has a result is skipped, so the job can be stopped
and started again. Failed ones are tried again and get a new line.

Usage:  python3 score.py [workers]      needs GITHUB_AUTH_TOKEN
"""
import concurrent.futures
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import time
import urllib.request

VERSION = "5.7.0"
BASE = f"https://github.com/ossf/scorecard/releases/download/v{VERSION}/"
TARBALL = f"scorecard_{VERSION}_linux_amd64.tar.gz"
BIN = "/out/bin/scorecard"
OUT = "/out/scorecard/results.jsonl"
WORKERS = int(sys.argv[1]) if len(sys.argv) > 1 else 2
TIMEOUT = 1800


def install():
    if os.path.exists(BIN):
        return
    data = urllib.request.urlopen(BASE + TARBALL, timeout=300).read()
    sums = urllib.request.urlopen(BASE + "scorecard_checksums.txt", timeout=60).read().decode()
    want = [line.split()[0] for line in sums.splitlines() if line.endswith(TARBALL)][0]
    if hashlib.sha256(data).hexdigest() != want:
        raise SystemExit("scorecard download does not match its checksum")
    os.makedirs(os.path.dirname(BIN), exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        member = [m for m in tar.getmembers() if m.name.split("/")[-1].startswith("scorecard") and m.isfile()][0]
        with open(BIN + ".tmp", "wb") as f:
            f.write(tar.extractfile(member).read())
    os.chmod(BIN + ".tmp", 0o755)
    os.replace(BIN + ".tmp", BIN)


def attempt(repo):
    row = {"repo": repo, "date": None, "score": None, "checks": {},
           "scorecard_version": VERSION, "error": None}
    try:
        p = subprocess.run([BIN, f"--repo={repo}", "--format=json"],
                           capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        row["error"] = "timeout"
        return row
    try:
        data = json.loads(p.stdout)
        row["date"], row["score"] = data.get("date"), data.get("score")
        row["checks"] = {c["name"]: c["score"] for c in data.get("checks") or []}
    except ValueError:
        row["error"] = (p.stderr.strip().splitlines() or ["no output"])[-1][-300:]
    return row


def one(repo):
    """Network errors from the cluster are common, so try a few times."""
    for wait in (0, 30, 120, 300):
        time.sleep(wait)
        row = attempt(repo)
        if row["error"] is None or "404" in row["error"] or row["error"] == "timeout":
            break
    return row


def main():
    install()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    done = set()
    if os.path.exists(OUT):
        with open(OUT) as f:
            rows = [json.loads(line) for line in f if line.strip()]
        # a repository that failed last time is tried again; readers take its last line
        done = {r["repo"] for r in rows if r["error"] is None}
    with open("/in/unscored.txt") as f:
        todo = [r for r in f.read().split() if r not in done]
    print(f"already done {len(done)}, to do {len(todo)}", flush=True)
    n = 0
    pool = concurrent.futures.ThreadPoolExecutor(WORKERS)
    with open(OUT, "a") as out:
        # written as each one finishes: a big repository can take many minutes
        for fut in concurrent.futures.as_completed([pool.submit(one, r) for r in todo]):
            row = fut.result()
            out.write(json.dumps(row, sort_keys=True) + "\n")
            out.flush()
            n += 1
            if n % 20 == 0:
                print(f"{n}/{len(todo)}  last: {row['repo']} {row['score']} {row['error'] or ''}", flush=True)
    print("finished", n, flush=True)


if __name__ == "__main__":
    main()
