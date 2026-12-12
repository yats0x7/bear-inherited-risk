"""Resolve a crate's dependencies with cargo.

deps.dev returns an error instead of a graph for about half the crates, and
where it has one it disagrees with cargo. So this asks cargo: a throwaway
package depends on exactly one crate, and `cargo tree` lists what a build
pulls in. Normal and build dependencies count, dev ones do not.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

CACHE = Path(".cache/cargo")
TIMEOUT = 900
TARGET = "x86_64-unknown-linux-gnu"  # same answer on every machine

MANIFEST = """[package]
name = "probe"
version = "0.0.0"
edition = "2021"

[dependencies]
"{crate}" = "={version}"
"""


def available() -> bool:
    return shutil.which("cargo") is not None


def parse_tree(output: str, crate: str) -> list[tuple[str, str]]:
    """Lines like `syn v2.0.119 (proc-macro)` from cargo tree, minus the crate itself."""
    deps = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[1].startswith("v") or parts[0] in (crate, "probe"):
            continue
        deps.add((parts[0], parts[1][1:]))
    return sorted(deps)


def resolve(crate: str, version: str) -> list[tuple[str, str]] | None:
    """Crates built into crate@version with default features, or None if cargo fails."""
    key = hashlib.sha256(f"{crate}@{version}".encode()).hexdigest()
    cached = CACHE / f"{key}.json"
    if cached.exists():
        stored = json.loads(cached.read_text())
        return None if stored is None else [tuple(d) for d in stored]

    deps = None
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "Cargo.toml").write_text(MANIFEST.format(crate=crate, version=version))
        Path(tmp, "src").mkdir()
        Path(tmp, "src", "lib.rs").write_text("")
        try:
            tree = subprocess.run(
                ["cargo", "tree", "--target", TARGET, "-e", "no-dev", "--prefix", "none", "--format", "{p}"],
                cwd=tmp,
                env={**os.environ, "CARGO_TERM_COLOR": "never"},
                capture_output=True,
                text=True,
                timeout=TIMEOUT,
                check=True,
            )
            deps = parse_tree(tree.stdout, crate)
        except subprocess.TimeoutExpired:
            return None
        except subprocess.CalledProcessError:
            deps = None

    CACHE.mkdir(parents=True, exist_ok=True)
    cached.write_text(json.dumps(deps))
    return deps
