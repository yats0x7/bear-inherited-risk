"""Small GUAC demo: load one SBOM, let GUAC pull OSV data, ask it a question.

Assumes an in-memory GUAC GraphQL server on localhost:8080, for example:

    docker network create bear-guac
    docker run -d --name bear-guac-gql --network bear-guac \\
        -p 127.0.0.1:8080:8080 --entrypoint /opt/guac/guacgql \\
        ghcr.io/guacsec/guac:v1.1.0 --gql-backend keyvalue

Then:

    uv run python -m bear_risk.guacdemo

The SBOM is s3fs as a project would have locked it a year before --as-of,
so it has known vulnerabilities for GUAC to find.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

import requests

from .lockfile import normalize, uv_compile, uv_nodes, version_as_of
from .syftcheck import syft_sbom

GUAC_IMAGE = "ghcr.io/guacsec/guac:v1.1.0"
GQL = "http://localhost:8080/query"
ROOT = "s3fs"
WORK = Path("work/guac")

# every package GUAC marked as affected, with the advisory ids
QUERY = """
{
  CertifyVuln(certifyVulnSpec: {}) {
    package { namespaces { names { name versions { version } } } }
    vulnerability { type vulnerabilityIDs { vulnerabilityID } }
  }
}
"""


def ingest(sbom: Path) -> None:
    out = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "bear-guac",
            "-v", f"{sbom.parent.resolve()}:/sbom:ro",
            "--entrypoint", "/opt/guac/guacone", GUAC_IMAGE,
            "collect", "files", f"/sbom/{sbom.name}",
            "--gql-addr", "http://bear-guac-gql:8080/query",
            "--add-vuln-on-ingest",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    # guacone exits 0 even when nothing was ingested
    if "were successful" in out.stderr + out.stdout and "1 of 1 were successful" not in out.stderr + out.stdout:
        raise RuntimeError("GUAC did not ingest the SBOM:\n" + (out.stderr or out.stdout)[-1500:])


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--as-of", default=date.today().isoformat())
    args = p.parse_args(argv)
    cutoff = (date.fromisoformat(args.as_of) - timedelta(days=365)).isoformat()

    version = version_as_of("pypi", ROOT, cutoff)
    folder = WORK / "src"
    reqs = uv_compile(ROOT, version, cutoff, folder)
    (folder / "req.in").unlink(missing_ok=True)
    depth = {n: d for n, _, d in uv_nodes(reqs, ROOT)}

    sbom = WORK / "sbom" / "s3fs.cdx.json"
    sbom.parent.mkdir(parents=True, exist_ok=True)
    # GUAC v1.1.0 does not recognise CycloneDX 1.7, which Syft writes by default
    sbom.write_text(json.dumps(syft_sbom(folder, "cyclonedx-json@1.5")))
    ingest(sbom)

    data = requests.post(GQL, json={"query": QUERY}, timeout=120).json()
    (WORK / "certify_vuln.json").write_text(json.dumps(data, indent=1))

    flaws_by_depth: Counter = Counter()
    pkgs_by_depth: dict[int, set] = {}
    for cv in data["data"]["CertifyVuln"]:
        vid = cv["vulnerability"]["vulnerabilityIDs"][0]["vulnerabilityID"]
        if cv["vulnerability"]["type"] == "novuln":
            continue
        for ns in cv["package"]["namespaces"]:
            for n in ns["names"]:
                d = depth.get(normalize(n["name"]))
                if d is None:
                    continue
                flaws_by_depth[d] += 1
                pkgs_by_depth.setdefault(d, set()).add(n["name"])

    lines = [
        f"# GUAC demo: {ROOT}=={version} locked as of {cutoff}",
        "",
        f"Packages in the SBOM: {len(depth)}. GUAC ingested it with `--add-vuln-on-ingest` and was asked:",
        "",
        "```graphql" + QUERY + "```",
        "",
        "| depth | affected packages | vulnerability links |",
        "|---|---|---|",
    ]
    for d in sorted(set(flaws_by_depth) | set(pkgs_by_depth)):
        lines.append(f"| {d} | {len(pkgs_by_depth.get(d, ()))} | {flaws_by_depth[d]} |")
    lines += ["", "GUAC links OSV ids as it finds them, so GHSA and PYSEC copies of one flaw can both appear here."]
    Path("results").mkdir(exist_ok=True)
    Path("results/guac_demo.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
