# bear-inherited-risk

A small prototype for one question from the OpenSSF BEAR mentorship idea
"Measuring Inherited Supply Chain Risk Across Open Source Ecosystems":

> Do projects with good Scorecard scores still inherit risk from weak or
> vulnerable dependencies?

It takes 20 popular packages, 10 from npm and 10 from PyPI, walks their
dependency trees, and compares each package's own OpenSSF Scorecard with the
repos it pulls in. It also asks OSV about known vulnerabilities twice. Once
for a fresh install, once for a lockfile that is a year old.

There are two parts. The pilot is 20 roots, small enough to check every
number by hand, and it is where I found out which data holds up and which
falls apart. The second part reruns the same tables on a much bigger
snapshot: five ecosystems, about 10,000 sampled packages each. That snapshot
also feeds an explorer where you can look up one package and see what sits
under it: https://depstudy.airis.org.in/

## Run it

Needs Python 3.12+, [uv](https://docs.astral.sh/uv/) and npm. npm is only
used for the lockfile step, and Docker only for the Syft and GUAC demos.

```sh
uv run bear-risk run --as-of 2026-12-05   # the 20-root pilot
uv run bear-risk scale                    # the same tables on 5 ecosystems
uv run pytest
```

The first run takes a couple of minutes. Every API response is cached in
`.cache/`, so later runs are fast and make no network calls. Delete `.cache/`
to refetch.

Optional demos:

```sh
uv run python -m bear_risk.syftcheck                     # Syft SBOM vs deps.dev, 2 roots
uv run python -m bear_risk.guacdemo --as-of 2026-12-05   # needs a GUAC server, see the file
```

## What it does

1. **Pick roots** (`roots.py`). Walk the npm download ranking
   (npm-high-impact 1.13.0, `topDownload`) and the PyPI 30 day download
   ranking (hugovk/top-pypi-packages, snapshot from 2026-12-01) from the top.
   Keep a package if deps.dev resolves its current version, it has at least
   3 direct dependencies, deps.dev links it to a GitHub repo, and no earlier
   root lives in the same repo. Stop at 10 per ecosystem. Both rankings are
   saved in `inputs/` so the pick is the same every run. Every candidate and
   the reason it was skipped goes to `data/root_selection_log.csv`.
2. **Get the trees** (`sources.py`, `collect.py`). deps.dev v3 gives the
   resolved graph. Depth is the shortest path from the root.
3. **Map packages to repos.** deps.dev lists source repo links with a
   provenance. A link backed by a publish attestation wins over plain
   package metadata, and funding links like `github.com/sponsors/...` are
   dropped.
4. **Score repos.** api.scorecard.dev, keeping the scan date of each result.
5. **Known vulnerabilities.** OSV `querybatch`, then `/v1/vulns/{id}`.
   GHSA and PYSEC copies of the same bug are merged through their aliases
   before counting (`vulnstats.py`).
6. **A year-old lockfile** (`lockfile.py`). Resolve each root the way a
   project would have locked it a year earlier, with `npm --before` and
   `uv pip compile --exclude-newer`, then ask OSV about those versions.
7. **Cross-check.** Resolve each root again today with npm/uv and compare
   the package names with deps.dev.
8. **Report** (`analyze.py`). Aggregate tables in `results/`, plus
   `results/summary.md` with all of them.

`data/` holds the per-package and per-repo tables. It stays out of git,
because the published results should only be aggregates. More on that under
"Fair reporting".

## What came out (as of 2026-12-05)

Small sample, so treat these as things to check at scale, not findings.

**Coverage is the first problem.** Leaving out dependencies that live in
the root's own repo, there are 98 dependency versions. 63 had a fresh Scorecard, 11 had one older
than 14 days, and 24 had none. 4 of the 20 roots had no Scorecard either.
Some gaps are moved repos: the Scorecard API only knows `starlette` under its
old `encode/` owner. Only 42 of the 98 repo links were backed by an
attestation. The rest come from metadata anyone can type.

**Some checks are mostly missing.** The API results for most repos have no
`Vulnerabilities`, `CI-Tests`, `Contributors` or `Dependency-Update-Tool`
check. Only 5 of 71 dependency repos had them, so Scorecard's own
Vulnerabilities check can't stand in for OSV here.

**Q1, which checks fail most.** "Failing" means a check score below 5.
Inconclusive (-1) results are left out.

| check | npm deps | PyPI deps |
|---|---|---|
| Code-Review | 86% | 34% |
| Maintained | 77% | 14% |
| Branch-Protection | 96% | 70% |
| Pinned-Dependencies | 82% | 53% |
| Security-Policy | 51% | 36% |

npm dependency repos fail a lot more often than PyPI ones. Part of that is
what npm trees look like: lots of tiny single-maintainer packages that are
done and rarely touched, which Scorecard reads as unmaintained and
unreviewed. Low here means "the practice isn't visible", not "this package is
dangerous". Full table: `results/q1_check_failures.csv`.

**Q2, hidden dependency risk.** 5 roots scored 7 or more themselves, and 3 of
those pull in at least one repo scoring below 5. In all 15 roots that have
both their own Scorecard and scored dependencies, at least one dependency
repo scores lower than the root.

Known vulnerabilities track time much more than depth:

- Fresh install of the current versions: no OSV advisories anywhere in the
  20 trees.
- Lockfile from 2025-12-05, left alone since: 8 of 10 PyPI roots and 1 of 10
  npm roots carry at least one affected version. 112 distinct flaws, 3
  critical and 41 high. 111 of the 112 were published after the lock date.
  Most sit at depth 1, but some show up at depth 2 and 3+
  (`results/q2_osv_by_depth_lockfile.csv`).

**Q3, shared weak points.** In the PyPI sample 11 dependency repos are
reached by 3 or more of the 10 roots, one of them by 6. Across both
ecosystems 9 repos that score below 5 are shared by 2+ roots, and between
them they reach 7 of the 20 roots. I left the names out of the results on
purpose.

**Thresholds matter a lot.** With the overall score, 37% to 61% of dependency
repos count as low depending on the cut-off (4, 5 or 6). With "any check
below the cut-off" every repo is low, which tells you nothing. Using only the
four practices Zahan et al. linked to fewer vulnerabilities (Maintained,
Code-Review, Branch-Protection, Security-Policy) gives 80% to 94%. See
`results/thresholds.csv`.

**deps.dev vs real resolvers.** For all 10 npm roots, deps.dev and
`npm install --package-lock-only` agree exactly. For PyPI, 6 of 10 match;
uv adds 4 packages in total that deps.dev leaves out. They come from
dependencies behind environment markers, `typing-extensions` on Python 3.12
is one.
Syft reading the lockfiles agreed (`results/syft_crosscheck.csv`).

**GUAC.** The demo loads one SBOM, s3fs as locked a year ago, into an
in-memory GUAC with `--add-vuln-on-ingest` and queries `CertifyVuln` over
GraphQL. GUAC finds affected packages at depths 1 to 3, see
`results/guac_demo.md`. GUAC
v1.1.0 doesn't accept CycloneDX 1.7, which current Syft writes by default,
so the demo asks Syft for 1.5.

## At scale (5 ecosystems)

`bear-risk scale` reads the snapshot behind the explorer, collected
2026-12-06. For each of PyPI, npm, crates.io, RubyGems and Go, about 10,000
packages were sampled across popularity tiers and resolved with the real
package manager, then matched to Scorecard and OSV. A root counts if it has
a Scorecard and at least 5 dependencies outside its own repo, one root per
repo. The numbers below are for the most downloaded tier. The other tiers
are in `results/scale_headline.csv`.

| | PyPI | npm | crates.io | RubyGems | Go |
|---|---|---|---|---|---|
| roots | 1,699 | 1,623 | 1,465 | 1,288 | 2,251 |
| has at least one dependency below 5 | 78% | 98% | 97% | 97% | 99% |
| same, for roots scoring 7+ | 76% | 93% | 100% | 87% | 99% |
| median share of a root's dependencies below 5 | 17% | 75% | 42% | 60% | 51% |
| dependency packages with a Scorecard | 70% | 82% | 66% | 58% | 90% |
| has a dependency with a known vulnerability | 3% | 13% | 20% | 10% | 83% |

What the pilot got right, and what it missed:

- "Has at least one low dependency" is nearly useless outside PyPI. It sits
  at 97% or more, so it can't tell ecosystems or projects apart. The share
  of dependencies that are low can: 17% for PyPI against 75% for npm.
- A good score of your own says little about what you pull in. Roots at 7+
  inherit a low dependency almost as often as everyone else.
- The threshold problem is the same everywhere. With a cut-off of 4, 37% of
  PyPI dependency repos count as low. With 6 it's 77%. For npm that's 69%
  and 91%. "Any check below the cut-off" flags 100% of repos in all five
  ecosystems (`results/scale_thresholds.csv`).
- The missing checks are missing at scale too. Only 2% to 5% of dependency
  repos have a `Vulnerabilities` result, and `CI-Tests` and `Contributors`
  are rarer still (`results/scale_checks.csv`).
- The pilot's 20 famous roots made things look better than they are, as its
  limitations guessed. `Maintained` fails for 14% of PyPI dependency repos
  in the pilot and 47% here.
- "Fresh installs have no known vulnerabilities" does not survive. It was
  true for 20 roots. Here 3% of PyPI roots and 13% of npm roots resolve to
  at least one affected version today.
- Go stands out at 83%. Go picks the oldest version that satisfies every
  requirement instead of the newest, so a Go build behaves like an old
  lockfile by design. That fits the pilot's lockfile result, but I haven't
  tested it directly.
- Known vulnerabilities climb as packages get less popular: 20% of the most
  downloaded crates.io roots against 63% in the deep tail. The share of low
  dependencies barely moves across tiers.

The snapshot has no Scorecard scan dates and no provenance for repo links,
so stale scores and attested links are still pilot-only. So is depth.

## Limitations

- The pilot is 20 roots, all near the top of the download charts. The
  bigger snapshot shows it understates inherited risk.
- The code that collected the 5-ecosystem snapshot is not in this repo yet,
  so that part can be re-analysed here but not re-collected. The snapshot
  files are pinned by hash in `inputs/depstudy-snapshot.json`.
- crates.io dependency lists include build-time dependencies.
- Scorecard's BigQuery dataset is gone since the move off GCP, so this uses
  the REST API one repo at a time. The weekly scan only reaches part of the
  listed repos, and some results here are over a month old.
- deps.dev PyPI graphs drop dependencies behind environment markers, and
  deps.dev has no Go graphs, so Go is left out.
- Repo links come from deps.dev. 56 of 98 are unverified metadata and some
  will be wrong.
- Scorecard is a heuristic about visible practices. It says nothing about
  code quality, and a finished tiny package can score low for good reasons.
- Nothing here claims cause and effect.
- The year-old lockfile uses one date and one platform, macOS with Python 3.12.

## Open design questions (draft notes)

- **Sampling.** Download rank is easy to reproduce but leans toward well-run
  packages. Next: add a random stratum from deps.dev or ecosyste.ms, and try
  Criticality Score once its issue-count bug is fixed
  (ossf/criticality_score#842).
- **Thresholds.** Report the overall score and a few key checks side by
  side. "Any check fails" flags everything.
- **Missing data.** Keep four buckets (fresh, stale, no Scorecard, no repo
  link) in every table instead of dropping rows. Follow repo renames before
  calling something unscored.
- **Depth.** Depth 1 to 3 covers almost everything in these trees. For known
  vulnerabilities, time since the lock matters more than depth, so study
  lockfile age as its own axis.
- **Fair reporting.** Publish aggregates and distributions. Keep names in a
  private working set and take them to maintainers directly, with an offer
  to help rather than a ranking.

## Fair reporting

`results/` has no list of low-scoring dependencies and no ranking of
maintainers. The tables only count things. Package and repo names stay in
the local `data/` folder. Only vulnerabilities already public in OSV are
used.

The explorer is different on purpose: it lets you look up a package by
name, because that is what a maintainer checking their own project needs.
Whether it should also list the most-shared weak packages by name is one of
the open questions above, and I haven't settled it.

## Layout

```
inputs/              pinned download rankings and snapshot hashes
src/bear_risk/
  http.py            cached, rate-limited HTTP
  sources.py         deps.dev, Scorecard API, OSV
  roots.py           root selection rule
  collect.py         fetch everything into data/
  lockfile.py        npm/uv resolution, year-old lockfiles, cross-check
  vulnstats.py       alias-aware OSV counting
  analyze.py         aggregate tables into results/
  scale.py           the same tables on the 5-ecosystem snapshot
  syftcheck.py       Syft demo
  guacdemo.py        GUAC demo
results/             aggregate output, committed
tests/               offline unit tests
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
