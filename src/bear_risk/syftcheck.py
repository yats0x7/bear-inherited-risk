"""Small demo: does Syft see the same packages deps.dev reports?

For one npm and one PyPI root we write a real lockfile (npm) or pinned
requirements file (uv), let Syft build a CycloneDX SBOM from it, and compare
package names with the deps.dev graph. Runs Syft from the official
anchore/syft Docker image.

    uv run python -m bear_risk.syftcheck
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pandas as pd

from . import sources
from .lockfile import normalize, npm_lock, uv_compile

SYFT_IMAGE = "anchore/syft:v1.57.2"
WORK = Path("work/syft")
EXAMPLES = [("npm", "yargs"), ("pypi", "aiohttp")]


def syft_sbom(folder: Path, fmt: str = "cyclonedx-json") -> dict:
    out = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{folder.resolve()}:/src:ro", SYFT_IMAGE, "dir:/src", "-o", fmt, "-q"],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(out.stdout)


def main() -> None:
    roots = pd.read_csv("data/roots.csv").set_index(["system", "name"])
    rows = []
    for system, name in EXAMPLES:
        version = roots.loc[(system, name), "version"]
        folder = WORK / system / name
        if system == "npm":
            npm_lock(name, version, None, folder)
            (folder / "package.json").unlink()  # let Syft read only the lockfile
        else:
            uv_compile(name, version, None, folder)
            (folder / "req.in").unlink()
        sbom = syft_sbom(folder)
        (folder / "sbom.cdx.json").write_text(json.dumps(sbom, indent=1))

        norm = (lambda n: n) if system == "npm" else normalize
        syft = {
            norm(f"{c['group']}/{c['name']}" if c.get("group") else c["name"])
            for c in sbom.get("components", [])
            if c.get("type") == "library"
        }
        syft.discard(norm(name))
        syft.discard("bear-probe")
        nodes, _ = sources.dependency_graph(system, name, version)
        dd = {norm(n.name) for n in nodes if n.depth > 0}
        rows.append(
            {
                "system": system,
                "root": f"{name}@{version}",
                "depsdev": len(dd),
                "syft": len(syft),
                "both": len(dd & syft),
                "only_depsdev": ", ".join(sorted(dd - syft)) or "-",
                "only_syft": ", ".join(sorted(syft - dd)) or "-",
            }
        )
    df = pd.DataFrame(rows)
    Path("results").mkdir(exist_ok=True)
    df.to_csv("results/syft_crosscheck.csv", index=False)
    print(df.to_string(index=False))


if __name__ == "__main__":
    main()
