"""Resolve dependencies with the real package manager, without running package code.

Runs inside a container that has the package manager (pip, npm or cargo).
Input:  /in/<eco>.txt   one "name version" per line; version "-" means the newest release
Output: /out/<eco>/resolved.jsonl   one JSON line per root
        /out/<eco>/locks/<n>/       the lockfile each resolution produced (for Syft)

  pip    uv pip compile --no-build                             (metadata only, no sdist build)
  npm    npm install --package-lock-only --ignore-scripts     (lockfile only, no scripts)
  cargo  cargo generate-lockfile + cargo metadata             (no build scripts run)

Usage:  python3 resolve.py pypi|npm|cargo|rubygems|go [workers]
"""
import concurrent.futures
import json
import os
import queue
import shutil
import subprocess
import sys
import time

ECO = sys.argv[1]
WORKERS = int(sys.argv[2]) if len(sys.argv) > 2 else 16
OUT = f"/out/{ECO}"
TIMEOUT = 300
NETWORK_ERRORS = ("i/o timeout", "dial tcp", "TLS handshake", "transfer too slow",
                  "connection reset", "ETIMEDOUT", "ECONNRESET", "Could not reach host")


SLOTS = queue.Queue()


def run(cmd, cwd, stdin=None):
    env = dict(os.environ)
    slot = None
    if cmd[0] == "cargo":
        # cargo takes one lock on its cache, so parallel runs would wait for
        # each other. Give every worker its own cache directory.
        slot = SLOTS.get()
        env["CARGO_HOME"] = f"/tmp/cargo-home-{slot}"
    try:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, text=True, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            out, err = p.communicate(stdin, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            # Do not wait for it to die: on this cluster a kill does not always
            # get through, and waiting would block everything behind it.
            try:
                p.kill()
            except OSError:
                pass
            raise
    finally:
        if slot is not None:
            SLOTS.put(slot)
    return p.returncode, out, err


def pypi(name, version, d):
    # uv resolves from package metadata only. pip's --dry-run --report downloads
    # every wheel first (gigabytes for torch), so it was dropped (LOG.md entry 12).
    # The "# via" comments uv writes are kept: depth.py reads them to tell
    # direct dependencies from the ones further down.
    spec = name if version == "-" else f"{name}=={version}"
    code, _, err = run(["uv", "pip", "compile", "-", "--no-build", "--no-header",
                        "--python-version", "3.12", "--quiet", "-o", "requirements.txt"], d, spec + "\n")
    if code != 0:
        lines = [l for l in err.strip().splitlines() if l.strip()]
        return None, " ".join(lines)[:300] if lines else "uv failed"
    pkgs = []
    with open(os.path.join(d, "requirements.txt")) as f:
        for line in f:
            line = line.split("#")[0].split(";")[0].strip()
            if "==" in line:
                n, v = line.split("==", 1)
                pkgs.append((n.split("[")[0].strip(), v.strip()))
    return sorted(set(pkgs)), None


def npm(name, version, d):
    with open(os.path.join(d, "package.json"), "w") as f:
        json.dump({"name": "study-root", "version": "1.0.0",
                   "dependencies": {name: "latest" if version == "-" else version}}, f)
    code, _, err = run(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit",
                        "--no-fund", "--omit=dev", "--loglevel=error"], d)
    if code != 0:
        return None, err.strip().splitlines()[-1][:300] if err.strip() else "npm failed"
    with open(os.path.join(d, "package-lock.json")) as f:
        lock = json.load(f)
    pkgs = set()
    for path, meta in lock.get("packages", {}).items():
        if not path or meta.get("dev") or meta.get("link") or "version" not in meta:
            continue
        pkgs.add((meta.get("name") or path.split("node_modules/")[-1], meta["version"],
                  bool(meta.get("optional"))))
    return sorted(pkgs), None


def cargo(name, version, d):
    os.makedirs(os.path.join(d, "src"))
    open(os.path.join(d, "src", "lib.rs"), "w").close()
    with open(os.path.join(d, "Cargo.toml"), "w") as f:
        f.write('[package]\nname = "study-root"\nversion = "0.0.0"\nedition = "2021"\n\n'
                f'[dependencies]\n{json.dumps(name)} = "{"*" if version == "-" else "=" + version}"\n')
    code, _, err = run(["cargo", "generate-lockfile", "--quiet"], d)
    if code != 0:
        return None, err.strip().splitlines()[-1][:300] if err.strip() else "cargo failed"
    # the lockfile covers every platform; cargo metadata gives the Linux subset
    code, out, err = run(["cargo", "metadata", "--format-version", "1", "--locked",
                          "--filter-platform", "x86_64-unknown-linux-gnu"], d)
    linux = None
    if code == 0:
        meta = json.loads(out)
        by_id = {p["id"]: (p["name"], p["version"]) for p in meta["packages"]}
        linux = {by_id[n["id"]] for n in meta["resolve"]["nodes"]}
    pkgs, cur = set(), {}
    with open(os.path.join(d, "Cargo.lock")) as f:
        for line in f.read().splitlines() + ["[[package]]"]:
            if line.strip() == "[[package]]":
                if cur.get("name") and cur["name"] != "study-root":
                    key = (cur["name"], cur["version"])
                    pkgs.add((key[0], key[1], linux is not None and key not in linux))
                cur = {}
            elif line.startswith(("name = ", "version = ")):
                k, v = line.split(" = ", 1)
                cur[k] = json.loads(v)
    return sorted(pkgs), None


def rubygems(name, version, d):
    with open(os.path.join(d, "Gemfile"), "w") as f:
        f.write('source "https://rubygems.org"\n' + f"gem {json.dumps(name)}"
                + ("" if version == "-" else f", {json.dumps(version)}") + "\n")
    # bundle lock reads the gem index only, nothing is installed
    code, out, err = run(["bundle", "lock"], d)
    if code != 0:
        lines = [l for l in (err + out).strip().splitlines() if l.strip()]
        return None, " ".join(lines)[:300] if lines else "bundle failed"
    pkgs, in_specs = set(), False
    with open(os.path.join(d, "Gemfile.lock")) as f:
        for line in f:
            if line.strip() == "specs:":
                in_specs = True
            elif in_specs and not line.startswith("    "):
                in_specs = False
            elif in_specs and line.startswith("    ") and not line.startswith("     ") and "(" in line:
                n, v = line.strip().rstrip(")").split(" (", 1)
                pkgs.add((n, v.split("-")[0]))      # drop the platform part: 1.16.0-x86_64-linux
    return sorted(pkgs), None


def go(name, version, d):
    env = ["env", "HOME=/tmp", "GOPATH=/tmp/go", "GOCACHE=/tmp/gocache", "GOFLAGS=-mod=mod",
           "CGO_ENABLED=0", "GOTOOLCHAIN=local"]
    code, _, err = run(env + ["go", "mod", "init", "study-root"], d)
    code, _, err = run(env + ["go", "get", f"{name}@{'latest' if version == '-' else version}"], d)
    if code != 0:
        lines = [l for l in err.strip().splitlines() if l.strip()]
        return None, lines[-1][:300] if lines else "go get failed"
    # Modules of the packages the module really imports (tests left out).
    # "go list -m all" would list much more: everything any dependency mentions.
    code, out, err = run(env + ["go", "list", "-e", "-deps", "-f",
                                "{{with .Module}}{{.Path}} {{.Version}}{{end}}", name + "/..."], d)
    if code != 0:
        lines = [l for l in err.strip().splitlines() if l.strip()]
        return None, lines[-1][:300] if lines else "go list failed"
    pkgs = {tuple(line.split()) for line in out.splitlines() if len(line.split()) == 2}
    if not pkgs:
        return None, "no packages found in the module"
    return sorted(pkgs), None


def norm(name):
    if ECO == "go":
        return name
    return name.lower().replace("_", "-").replace(".", "-")


def one(item):
    i, name, version = item
    d = os.path.join(OUT, "locks", str(i))
    shutil.rmtree(d, ignore_errors=True)    # leftovers of an earlier try
    os.makedirs(d)
    row = {"n": i, "name": name, "version": version, "packages": None, "error": None}
    try:
        fn = {"pypi": pypi, "npm": npm, "cargo": cargo, "rubygems": rubygems, "go": go}[ECO]
        for wait in (0, 20, 60, 180):
            # the cluster's connection drops under load; a network error is tried again
            time.sleep(wait)
            if wait:
                shutil.rmtree(d, ignore_errors=True)
                os.makedirs(d)
            row["packages"], row["error"] = fn(name, version, d)
            if not (row["error"] and any(w in row["error"] for w in NETWORK_ERRORS)):
                break
        if row["packages"] is not None:
            # the root is in its own list: note its resolved version, keep only dependencies
            same = [p for p in row["packages"] if norm(p[0]) == norm(name)]
            if same:
                row["version"] = same[-1][1]
                row["packages"] = [p for p in row["packages"] if norm(p[0]) != norm(name)]
    except subprocess.TimeoutExpired:
        row["error"] = "timeout"
    except Exception as e:      # keep going, record what happened
        row["error"] = f"{type(e).__name__}: {e}"[:300]
    return row


def main():
    for i in range(WORKERS):
        SLOTS.put(i)
    os.makedirs(os.path.join(OUT, "locks"), exist_ok=True)
    with open(f"/in/{ECO}.txt") as f:
        items = [(i, *line.split()) for i, line in enumerate(f) if line.strip()]
    # A job that is started again carries on: roots that already have a result
    # are kept, the ones that hit a timeout or the network are tried again.
    path, kept = os.path.join(OUT, "resolved.jsonl"), []
    if os.path.exists(path):
        with open(path) as f:
            rows = [json.loads(line) for line in f if line.strip()]
        kept = [r for r in rows if not r["error"] or
                (r["error"] != "timeout" and not any(w in r["error"] for w in NETWORK_ERRORS))]
        have = {r["n"] for r in kept}
        items = [item for item in items if item[0] not in have]
        with open(path + ".tmp", "w") as f:
            f.writelines(json.dumps(r) + "\n" for r in kept)
        os.replace(path + ".tmp", path)
        print(f"{ECO}: kept {len(kept)}, to do {len(items)}", flush=True)
    done = 0
    pool = concurrent.futures.ThreadPoolExecutor(WORKERS)
    futures = [pool.submit(one, item) for item in items]
    with open(path, "a") as out:
        # written as each one finishes, so one slow package holds nothing up
        for fut in concurrent.futures.as_completed(futures):
            out.write(json.dumps(fut.result()) + "\n")
            out.flush()
            done += 1
            if done % 200 == 0:
                print(f"{ECO}: {done}/{len(items)}", flush=True)
    print(f"{ECO}: finished {done}", flush=True)
    sys.stdout.flush()
    os._exit(0)     # do not wait for abandoned child processes


if __name__ == "__main__":
    main()
