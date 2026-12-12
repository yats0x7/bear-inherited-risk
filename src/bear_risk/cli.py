"""bear-risk run      fetch (cached) data, then write results/
bear-risk collect  only fetch data into data/
bear-risk analyze  only rebuild results/ from data/
bear-risk scale    rerun the aggregate tables on the 5-ecosystem snapshot

collect also resolves every root with npm/uv twice: as a lockfile from a year
before --as-of, and as of today to cross-check deps.dev. Skip that with
--no-lockfiles if npm or uv is missing.
"""

from __future__ import annotations

import argparse
from datetime import date


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="bear-risk", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["run", "collect", "analyze", "scale"])
    p.add_argument("--as-of", default=date.today().isoformat(), help="date used to decide if a Scorecard is stale (YYYY-MM-DD)")
    p.add_argument("--no-lockfiles", action="store_true", help="skip the npm/uv resolution steps")
    args = p.parse_args(argv)

    if args.command in ("run", "collect"):
        from .collect import collect

        collect()
        if not args.no_lockfiles:
            from .lockfile import collect_lockfiles, compare_with_depsdev

            collect_lockfiles(args.as_of)
            compare_with_depsdev()
    if args.command in ("run", "analyze"):
        from .analyze import analyze

        analyze(as_of=args.as_of)
    if args.command == "scale":
        from .scale import scale

        scale()


if __name__ == "__main__":
    main()
