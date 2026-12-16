"""How many steps away from the root is each dependency?

Reads  <dir>/resolved.jsonl and <dir>/locks/<n>/   (written by resolve.py)
Writes <dir>/depth.jsonl    one line per root: {n, name, depth: {dependency: steps}}
       1 = the root asks for it directly, 2 = a dependency of a dependency, ...

The lock files hold the edges: package-lock.json (npm), Cargo.lock (cargo),
and the "# via" comments in requirements.txt (uv).

Usage:  python3 depth.py pypi|npm|cargo <dir>      e.g. /out/run-15000/npm
"""
import collections
import json
import os
import re
import sys
import tomllib

ECO, DIR = sys.argv[1], sys.argv[2]


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower() if ECO == "pypi" else name


def bfs(edges, start):
    dist, todo = {start: 0}, collections.deque([start])
    while todo:
        node = todo.popleft()
        for nxt in edges.get(node, ()):
            if nxt not in dist:
                dist[nxt] = dist[node] + 1
                todo.append(nxt)
    return dist


def npm(d, root):
    with open(os.path.join(d, "package-lock.json")) as f:
        packages = json.load(f)["packages"]

    def find(path, name):
        # node looks in the package's own node_modules first, then upwards
        while True:
            cand = (path + "/" if path else "") + "node_modules/" + name
            if cand in packages:
                return cand
            if not path:
                return None
            path = path.rsplit("/node_modules/", 1)[0] if "/node_modules/" in path else ""

    edges = {}
    for path, p in packages.items():
        wanted = {**p.get("dependencies", {}), **p.get("optionalDependencies", {}), **p.get("peerDependencies", {})}
        edges[path] = [t for t in (find(path, n) for n in wanted) if t]
    out = {}
    for path, steps in bfs(edges, "").items():
        if path:
            name = packages[path].get("name") or path.rsplit("node_modules/", 1)[1]
            out[name] = min(out.get(name, 99), steps - 1)
    return out


def cargo(d, root):
    with open(os.path.join(d, "Cargo.lock"), "rb") as f:
        packages = tomllib.load(f).get("package", [])
    edges = {p["name"]: [dep.split()[0] for dep in p.get("dependencies", [])] for p in packages}
    return {name: steps - 1 for name, steps in bfs(edges, "study-root").items()}


def pypi(d, root):
    edges, current = collections.defaultdict(list), None
    with open(os.path.join(d, "requirements.txt")) as f:
        for line in f:
            if "==" in line and not line.startswith(" "):
                current = norm(line.split("==")[0].split("[")[0].strip())
            elif current and "#" in line:
                parent = line.split("#", 1)[1].replace("via", "", 1).strip()
                if parent and not parent.startswith("-r"):
                    edges[norm(parent)].append(current)
    return bfs(edges, norm(root))


def rubygems(d, root):
    # Gemfile.lock GEM/specs: a 4-space line is "name (version)", the 6-space
    # lines under it are that gem's direct dependencies. BFS from the root gem.
    edges, current = {}, None
    with open(os.path.join(d, "Gemfile.lock")) as f:
        inspecs = False
        for line in f.read().splitlines():
            if line.strip() == "specs:":
                inspecs = True
            elif inspecs and line[:1] not in (" ", "") and line.strip():
                inspecs = False
            elif inspecs and line.startswith("    ") and not line.startswith("     "):
                current = line.strip().split(" ")[0]
                edges.setdefault(current, [])
            elif inspecs and line.startswith("      ") and current:
                edges[current].append(line.strip().split(" ")[0])
    return bfs(edges, root)


def go(d, root):
    # go.mod marks direct requires and indirect ones (// indirect). That is the
    # direct/indirect split, not the full graph (go mod graph was not saved),
    # so indirect is recorded as depth 2 (a floor): "not chosen directly".
    out = {}
    with open(os.path.join(d, "go.mod")) as f:
        text = f.read()
    import re as _re
    for m in _re.finditer(r"^\s*(?:require\s+)?([^\s()/][^\s]*/[^\s]+)\s+v\S+(\s*//\s*indirect)?\s*$",
                          text, _re.M):
        name = m.group(1)
        if name != "study-root":
            out[name] = 2 if m.group(2) else 1
    return out


def main():
    read = {"npm": npm, "cargo": cargo, "pypi": pypi, "rubygems": rubygems, "go": go}[ECO]
    done = failed = 0
    with open(os.path.join(DIR, "resolved.jsonl")) as f, open(os.path.join(DIR, "depth.jsonl"), "w") as out:
        for row in map(json.loads, f):
            if row["error"]:
                continue
            try:
                depth = read(os.path.join(DIR, "locks", str(row["n"])), row["name"])
            except Exception as e:      # one odd lock file should not stop the run
                failed += 1
                continue
            depth = {k: v for k, v in depth.items() if v >= 1 and norm(k) != norm(row["name"])}
            out.write(json.dumps({"n": row["n"], "name": row["name"], "depth": depth}) + "\n")
            done += 1
    print(f"{ECO}: {done} roots, {failed} lock files not readable", flush=True)


if __name__ == "__main__":
    main()
