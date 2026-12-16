# bear-inherited-risk

Work on one question from the OpenSSF BEAR mentorship idea "Measuring
Inherited Supply Chain Risk Across Open Source Ecosystems":

> Do projects with good Scorecard scores still inherit risk from weak or
> vulnerable dependencies?

The repo has three parts.

- A pilot on 20 npm and PyPI packages, small enough to check every number
  by hand. It is where I found out which data holds up and which falls
  apart. See [docs/pilot.md](docs/pilot.md).
- The same tables on five ecosystems, the top 10,000 packages of each
  ranking plus some lower rank ranges, with every tree resolved by the
  package manager itself. See [docs/at-scale.md](docs/at-scale.md).
- The collector that built that snapshot on a cluster, and its research
  log. See [collector/](collector/) and [collector/LOG.md](collector/LOG.md).

The snapshot also feeds an explorer where you can look up one package and
see what sits under it: https://depstudy.airis.org.in/

## What came out

Projects from the top 10,000 of each ranking that have a Scorecard and at
least 5 dependencies outside their own repo, one project per repo. "Low"
is a Scorecard score below 5.

| | PyPI | npm | crates.io | RubyGems | Go |
|---|---|---|---|---|---|
| projects | 1,699 | 1,623 | 1,465 | 1,288 | 2,251 |
| has at least one low dependency | 78% | 98% | 97% | 97% | 99% |
| same, for projects scoring 7+ | 76% | 93% | 100% | 87% | 99% |
| median share of a project's dependencies that are low | 17% | 75% | 42% | 60% | 51% |
| rank correlation, own score against dependencies' median | 0.06 | 0.38 | 0.03 | 0.02 | 0.41 |
| scores 5+ while its dependencies' median is low | 1% | 63% | 33% | 61% | 38% |
| depends on one of the 10 most shared low repos | 49% | 54% | 91% | 76% | 81% |
| has a dependency with a known vulnerability | 3% | 13% | 20% | 10% | 83% |

Four of the rankings are by downloads. Go has no download counts, so it is
ranked by dependent repos.

- "Has at least one low dependency" is true of almost everyone outside
  PyPI, so it can't tell projects apart. It mostly measures how big the
  tree is.
- A project's own score says little about what it depends on. The
  correlation is near zero in PyPI, crates.io and RubyGems, and moderate in
  npm and Go.
- A project that looks fine and sits on mostly low dependencies is rare in
  PyPI and the usual case in npm and RubyGems.
- Where the weakness sits differs. Without the 50 most shared low repos,
  crates.io drops from 33% to 10% and RubyGems from 61% to 18%. npm only
  goes from 63% to 53%, so helping a few shared packages would change less
  there.
- Many of the most shared low packages are not neglected. They have a
  licence and no risky workflows, and lose points on process checks and on
  `Maintained`, which reads a finished small library as an abandoned one
  (entry 18 of the log).
- Vulnerability numbers depend on when the tree was resolved. The pilot's
  fresh installs had no OSV advisories and its year-old lockfiles had 112
  distinct flaws. Go's 83% is mostly golang.org/x modules.

Things that went wrong and are written up: the pilot sample changed by 5 of
20 packages when I picked it again eight days later, and deps.dev stopped
computing new dependency graphs on 2026-12-14. Both are in
[docs/pilot.md](docs/pilot.md).

## Run it

Needs Python 3.12+, [uv](https://docs.astral.sh/uv/) and npm. npm is only
used for the lockfile step, so without it add `--no-lockfiles`. Docker is
only for the Syft and GUAC demos.

```sh
uv run bear-risk run --as-of 2026-12-05   # the 20-root pilot
uv run bear-risk run --reselect           # same, but pick the 20 roots again
uv run bear-risk scale                    # the same tables on 5 ecosystems
uv run bear-risk snapshot --limit 200     # rebuild part of it: about an hour, several GB
uv run bear-risk compare                  # and check it against the original
uv run pytest
```

`snapshot` needs `go` and `cargo` for the Go and crates.io parts. Without
them, name the ecosystems you want: `--eco pypi --eco npm`.

The first run takes a couple of minutes. Every API response is cached in
`.cache/`, so later runs are fast and make no network calls. Delete `.cache/`
to refetch. A fresh clone has no cache, so it gets today's Scorecards and
its numbers land a point or two from the ones in `docs/pilot.md`.

Optional demos:

```sh
uv run python -m bear_risk.syftcheck                     # Syft SBOM vs deps.dev, 2 roots, after a pilot run
uv run python -m bear_risk.guacdemo --as-of 2026-12-05   # needs a GUAC server, see the file
```

The collector has its own steps, see
[collector/README.md](collector/README.md). It also has `check.py`, which
reads a lock file and gives the Scorecard status of everything in it:

```sh
python3 collector/check.py path/to/package-lock.json
```

## Limitations

The full list is in [docs/limitations.md](docs/limitations.md). The ones
that matter most:

- Scorecard is a heuristic about visible practices. A low score is not the
  same as dangerous, and nothing here claims cause and effect.
- 10% to 42% of dependency packages have no Scorecard at all, so every
  share of low dependencies is a lower bound.
- A score describes the repo as it is today, and it gets attached to
  whatever version a tree resolves to.
- OSV matches package versions. Nothing here checks whether the vulnerable
  code is reachable.
- The pilot is 20 packages and its sample depends on the day it was picked.

## Fair reporting

`results/` has no list of low-scoring dependencies and no ranking of
maintainers. The tables only count things. Names of dependencies and their
repos stay in the local `data/` folder. The 20 roots are named in
`inputs/pilot-roots.csv`, and the Syft and GUAC outputs name the roots they
ran on. Only vulnerabilities already public in OSV are used.

Two places do name packages. The research log names them where an entry is
about specific ones, as in entry 18. Its ranked list of low packages with
every check score is left out of git. The explorer lets you look up a
package by name, because that is what a maintainer checking their own
project needs. Right now it also lists the 14 weak packages that the most
projects share, by name. That goes against the rule above. Whether it
should stay is one of the open questions, and I haven't settled it.

## Layout

```
docs/
  pilot.md           the 20-root pilot: method and results
  at-scale.md        the 5-ecosystem tables and the rebuild check
  limitations.md     limitations and open design questions
inputs/              download rankings, the pilot's 20 roots, snapshot hashes
src/bear_risk/
  http.py            cached, rate-limited HTTP
  sources.py         deps.dev, Scorecard API, OSV
  roots.py           root selection rule
  collect.py         fetch everything into data/
  lockfile.py        npm/uv resolution, year-old lockfiles, cross-check
  vulnstats.py       alias-aware OSV counting
  analyze.py         aggregate tables into results/
  scale.py           the same tables on the 5-ecosystem snapshot
  snapshot.py        rebuild that snapshot without a cluster, compare
  gems.py            RubyGems resolver
  gomod.py           Go resolver, runs the go tool
  cargo.py           crates.io resolver, runs cargo
  syftcheck.py       Syft demo
  guacdemo.py        GUAC demo
results/             aggregate output, committed
tests/               offline unit tests
collector/
  LOG.md             research log, 23 entries
  sample.py          pick packages from each ranking
  cluster/           resolver, SBOM, Scorecard and GUAC jobs for k3s
  enrich.py          join with repos, Scorecard and OSV
  analyze*.py        the numbers in collector/results/
  check.py           Scorecard status of a lock file
  site/              the explorer page and its build scripts
```

## Background reading

- Zahan et al., "OpenSSF Scorecard: On the Path Toward Ecosystem-wide
  Automated Security Metrics", IEEE S&P 2023. https://arxiv.org/abs/2208.03412
- Zahan et al., "Do Software Security Practices Yield Fewer
  Vulnerabilities?", ICSE-SEIP 2023. https://arxiv.org/abs/2210.14884
- Zahan, Rahman, Williams, "Assumptions to Evidence" (npm), 2025.
  https://arxiv.org/abs/2504.14026

## License

Apache-2.0, see `LICENSE`.
