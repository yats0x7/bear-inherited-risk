"""Resolve a gem's runtime dependencies from the RubyGems compact index.

deps.dev lists what a gem asks for but does not resolve it, so this does the
resolving: every dependency gets the newest release that satisfies all the
requirements placed on it. It is simpler than bundler (no backtracking), and
it ignores which Ruby a release needs.
"""

from __future__ import annotations

import re
from functools import lru_cache

from .http import NotFound, fetch_text

INDEX = "https://index.rubygems.org/info"
SKIP = {"bundler"}  # the tool itself, not something a project inherits
MAX_ROUNDS = 40


def parse_version(text: str) -> tuple[int, ...] | None:
    """Numeric release as a tuple, or None for pre-releases like 2.0.0.rc1."""
    parts = text.strip().split(".")
    if not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


def _key(version: tuple[int, ...]) -> tuple[int, ...]:
    # 1.0 and 1.0.0 are the same release
    while len(version) > 1 and version[-1] == 0:
        version = version[:-1]
    return version


def _numeric_prefix(text: str) -> tuple[int, ...]:
    parts = []
    for p in text.strip().split("."):
        if not p.isdigit():
            break
        parts.append(int(p))
    return tuple(parts) or (0,)


def satisfies(version: tuple[int, ...], requirement: str) -> bool:
    m = re.match(r"\s*(~>|>=|<=|!=|=|>|<)?\s*(\S+)", requirement)
    op, wanted = m.group(1) or "=", _numeric_prefix(m.group(2))
    v, w = _key(version), _key(wanted)
    if op == "~>":
        # ~> 2.1.3 allows 2.1.x, ~> 2.1 allows 2.x
        upper = wanted[:-2] + (wanted[-2] + 1,) if len(wanted) > 1 else (wanted[0] + 1,)
        return v >= w and v < _key(upper)
    return {"=": v == w, "!=": v != w, ">": v > w, "<": v < w, ">=": v >= w, "<=": v <= w}[op]


def parse_info(text: str) -> dict[str, list[tuple[str, list[str]]]]:
    """Compact index file -> {version: [(dependency, [requirements])]}.

    Lines look like `4.2.2 rack:< 4&>= 3.0.0,tilt:~> 2.0|checksum:...`.
    Platform builds (1.19.7-x86_64-linux) are skipped.
    """
    out: dict[str, list[tuple[str, list[str]]]] = {}
    for line in text.splitlines():
        if line == "---" or not line.strip():
            continue
        head, _, _meta = line.partition("|")
        version, _, deps = head.partition(" ")
        if "-" in version:
            continue
        parsed = []
        for item in filter(None, deps.split(",")):
            name, _, reqs = item.partition(":")
            parsed.append((name, reqs.split("&")))
        out[version] = parsed
    return out


@lru_cache(maxsize=None)
def releases(gem: str) -> dict[str, list[tuple[str, list[str]]]] | None:
    try:
        return parse_info(fetch_text(f"{INDEX}/{gem}"))
    except NotFound:
        return None


def newest(gem: str, requirements: list[str]) -> str | None:
    best = None
    for version in releases(gem) or {}:
        parsed = parse_version(version)
        if parsed is None or not all(satisfies(parsed, r) for r in requirements):
            continue
        if best is None or _key(parsed) > _key(parse_version(best)):
            best = version
    return best


def resolve(gem: str, version: str) -> list[tuple[str, str]] | None:
    """(name, version) for everything the gem pulls in, or None if stuck."""
    if version not in (releases(gem) or {}):
        return None
    chosen = {gem: version}
    for _ in range(MAX_ROUNDS):
        wanted: dict[str, list[str]] = {}
        stack, seen = [gem], set()
        while stack:
            g = stack.pop()
            if g in seen:
                continue
            seen.add(g)
            for dep, reqs in releases(g)[chosen[g]]:
                if dep in SKIP:
                    continue
                wanted.setdefault(dep, []).extend(reqs)
                if dep in chosen:
                    stack.append(dep)

        changed = False
        for dep, reqs in wanted.items():
            current = chosen.get(dep)
            if current and all(satisfies(parse_version(current), r) for r in reqs):
                continue
            pick = newest(dep, reqs)
            if pick is None:
                return None
            chosen[dep] = pick
            changed = True
        chosen = {g: v for g, v in chosen.items() if g == gem or g in wanted}
        if not changed:
            return sorted((g, v) for g, v in chosen.items() if g != gem)
    return None
