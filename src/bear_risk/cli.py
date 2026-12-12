"""bear-risk run      fetch (cached) data, then write results/
bear-risk collect  only fetch data into data/
bear-risk analyze  only rebuild results/ from data/
bear-risk scale    rerun the aggregate tables on the 5-ecosystem snapshot
bear-risk snapshot rebuild that snapshot (or part of it) from public sources
bear-risk compare  check a rebuilt snapshot against the pinned one

collect also resolves every root with npm/uv twice: as a lockfile from a year
before --as-of, and as of today to cross-check deps.dev. Skip that with
--no-lockfiles if npm or uv is missing.
"""

from __future__ import annotations

import argparse
from datetime import date
from pathlib import Path


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="bear-risk", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["run", "collect", "analyze", "scale", "snapshot", "compare"])
    p.add_argument("--as-of", default=date.today().isoformat(), help="date used to decide if a Scorecard is stale (YYYY-MM-DD)")
    p.add_argument("--no-lockfiles", action="store_true", help="skip the npm/uv resolution steps")
    p.add_argument("--reselect", action="store_true", help="pick the roots again instead of using inputs/pilot-roots.csv")
    p.add_argument("--eco", action="append", help="snapshot: ecosystem to build, repeatable (default all five)")
    p.add_argument("--limit", type=int, help="snapshot: roots per ecosystem, spread evenly over the ranking")
    p.add_argument("--ranking", type=Path, help="snapshot: file with one package name per line, most downloaded first")
    p.add_argument("--snapshot", type=Path, help="folder of a rebuilt snapshot (default work/snapshot)")
    args = p.parse_args(argv)

    if args.command in ("run", "collect"):
        from .collect import collect

        collect(reselect=args.reselect)
        if not args.no_lockfiles:
            from .lockfile import collect_lockfiles, compare_with_depsdev

            collect_lockfiles(args.as_of)
            compare_with_depsdev()
    if args.command in ("run", "analyze"):
        from .analyze import analyze

        analyze(as_of=args.as_of)
    if args.command == "scale":
        from .scale import scale

        scale(args.snapshot)
    if args.command == "snapshot":
        from .snapshot import ECOSYSTEMS, OUT, snapshot

        snapshot(args.eco or list(ECOSYSTEMS), args.limit, args.ranking, args.snapshot or OUT)
    if args.command == "compare":
        from .snapshot import OUT, compare

        compare(args.snapshot or OUT)


if __name__ == "__main__":
    main()
