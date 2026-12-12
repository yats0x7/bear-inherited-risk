"""Resolve a Go module's dependencies with the go tool.

deps.dev has no resolved graph for Go. A module's go.mod also lists modules
that only its tests or optional build tags need, so reading it overcounts.
This asks go which modules provide the packages that actually get built.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

CACHE = Path(".cache/gomod")
TIMEOUT = 900
LIST_FORMAT = "{{with .Module}}{{.Path}} {{.Version}}{{end}}"


def available() -> bool:
    return shutil.which("go") is not None


def parse_list(output: str, module: str) -> list[tuple[str, str]]:
    """Lines of `path version` from go list, minus the module itself."""
    deps = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[0] in (module, "probe"):
            continue
        deps.add((parts[0], parts[1]))
    return sorted(deps)


def resolve(module: str, version: str) -> list[tuple[str, str]] | None:
    """Modules built into module@version, or None when go cannot load it.

    Runs in a throwaway module that requires only this one. Fixed to
    linux/amd64 so the answer is the same on every machine.
    """
    key = hashlib.sha256(f"{module}@{version}".encode()).hexdigest()
    cached = CACHE / f"{key}.json"
    if cached.exists():
        stored = json.loads(cached.read_text())
        return None if stored is None else [tuple(d) for d in stored]

    env = {
        **os.environ,
        "GOFLAGS": "-mod=mod",
        "GOWORK": "off",
        "GOTOOLCHAIN": "local",
        "GOOS": "linux",
        "GOARCH": "amd64",
        "CGO_ENABLED": "0",
    }
    deps = None
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "go.mod").write_text("module probe\n\ngo 1.21\n")
        try:
            subprocess.run(
                ["go", "get", f"{module}@{version}"], cwd=tmp, env=env, capture_output=True, timeout=TIMEOUT, check=True
            )
            listed = subprocess.run(
                ["go", "list", "-e", "-deps", "-f", LIST_FORMAT, f"{module}/..."],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                timeout=TIMEOUT,
                check=True,
            )
            deps = parse_list(listed.stdout, module)
        except subprocess.TimeoutExpired:
            return None
        except subprocess.CalledProcessError:
            deps = None

    CACHE.mkdir(parents=True, exist_ok=True)
    cached.write_text(json.dumps(deps))
    return deps
