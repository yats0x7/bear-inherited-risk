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
snapshot: five ecosystems, the 10,000 most downloaded packages in each plus
some lower rank ranges. That snapshot
also feeds an explorer where you can look up one package and see what sits
under it: https://depstudy.airis.org.in/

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
its numbers land a point or two from the ones below.

Optional demos:

```sh
uv run python -m bear_risk.syftcheck                     # Syft SBOM vs deps.dev, 2 roots, after a pilot run
uv run python -m bear_risk.guacdemo --as-of 2026-12-05   # needs a GUAC server, see the file
```

## What it does

1. **Pick roots** (`roots.py`). Walk the npm download ranking
   (npm-high-impact 1.13.0, `topDownload`) and the PyPI 30 day download
   ranking (hugovk/top-pypi-packages, snapshot from 2026-12-01) from the top.
   Keep a package if deps.dev resolves its current version, it has at least
   3 direct dependencies, deps.dev links it to a GitHub repo, and no earlier
   root lives in the same repo. Stop at 10 per ecosystem. Both rankings are
   saved in `inputs/`. The pick still depends on the day, because the rule
   asks deps.dev. So the 20 roots I got on 2026-12-05 are saved in
   `inputs/pilot-roots.csv` and every run reuses them. `--reselect` picks
   again and writes each candidate and why it was skipped to
   `data/root_selection_log.csv`.
2. **Get the trees** (`sources.py`, `collect.py`). deps.dev v3 gives the
   resolved graph. Depth is the shortest path from the root.
3. **Map packages to repos.** deps.dev lists source repo links with a
   provenance. A link backed by a publish attestation wins over plain
   package metadata, and funding links like `github.com/sponsors/...` are
   dropped.
4. **Score repos.** api.scorecard.dev, keeping the scan date of each result.
   The API is case sensitive, so a miss is retried under the spelling in
   deps.dev's project record. If the API still has nothing, deps.dev's own
   copy of the result is used. The copies I got are from 2026-08-24.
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
the root's own repo, there are 98 dependency versions. 69 had a fresh Scorecard, 13 had one older
than 14 days, and 16 had none. 3 of the 20 roots had no Scorecard either.
Some gaps are moved repos: the Scorecard API only knows `starlette` under its
old `encode/` owner. Some were my own bug. The API is case sensitive and
deps.dev hands out lower-cased repo names, so `Kludex/uvicorn` style names
came back as "not found" until the rebuild described under "At scale"
showed scores I was missing. That hid 6 of 107 repos. 2 more have no result
in the API today but do in deps.dev's older copy. Only 42 of the 98 repo links were backed by an
attestation. The rest come from metadata anyone can type.

**Some checks are mostly missing.** The API results for most repos have no
`Vulnerabilities`, `CI-Tests`, `Contributors` or `Dependency-Update-Tool`
check. Only 5 of 78 dependency repos had them, so Scorecard's own
Vulnerabilities check can't stand in for OSV here.

**Q1, which checks fail.** "Failing" means a check score below 5.
Inconclusive (-1) results are left out. These are five checks I picked: the
four that Zahan et al. single out, plus Pinned-Dependencies. Each cell is
out of 25 to 39 repos.

| check | npm deps | PyPI deps |
|---|---|---|
| Code-Review | 85% | 37% |
| Maintained | 77% | 15% |
| Branch-Protection | 96% | 73% |
| Pinned-Dependencies | 80% | 54% |
| Security-Policy | 49% | 38% |

npm dependency repos fail a lot more often than PyPI ones. Part of that is
what npm trees look like: lots of tiny single-maintainer packages that are
done and rarely touched, which Scorecard reads as unmaintained and
unreviewed. Low here means "the practice isn't visible", not "this package is
dangerous". Fuzzing and SAST fail more often than anything in this table,
97% to 100% for npm, and so does CII-Best-Practices. Full table:
`results/q1_check_failures.csv`.

**Q2, hidden dependency risk.** 5 roots scored 7 or more themselves, and 3 of
those pull in at least one repo scoring below 5. In all 16 roots that have
both their own Scorecard and scored dependencies, at least one dependency
repo scores lower than the root.

Known vulnerabilities track time much more than depth:

- Fresh install of the current versions: no OSV advisories anywhere in the
  20 trees.
- Lockfile from 2025-12-05, left alone since: 8 of 10 PyPI roots and 1 of 10
  npm roots carry at least one affected version. 112 distinct flaws, 3
  critical and 41 high. 111 of the 112 were published after the lock date.
  Most sit at depth 1, but some show up at depth 2 and 3+
  (`results/q2_lockfile_summary.csv`, `results/q2_osv_by_depth_lockfile.csv`).

**Q3, shared weak points.** In the PyPI sample 11 dependency repos are
reached by 3 or more of the 10 roots, one of them by 6. Across both
ecosystems 11 repos that score below 5 are shared by 2+ roots, and between
them they reach 7 of the 20 roots. I left the names out of the results on
purpose.

**Thresholds matter a lot.** With the overall score, 37% to 62% of dependency
repos count as low depending on the cut-off (4, 5 or 6). With "any check
below the cut-off" every repo is low, which tells you nothing. Using only the
four practices Zahan et al. found mattered most for vulnerability counts
(Maintained, Code-Review, Branch-Protection, Security-Policy) gives 81% to
94%. A check with no result counts as not failing there. See
`results/thresholds.csv`.

**deps.dev vs real resolvers.** For all 10 npm roots, deps.dev and
`npm install --package-lock-only` agree exactly. For PyPI, 6 of 10 match;
uv adds 4 packages in total that deps.dev leaves out. They come from
dependencies behind environment markers, `typing-extensions` on Python 3.12
is one.
Syft reading the lockfiles agreed (`results/syft_crosscheck.csv`).

**The sample moved when I picked it again.** On 2026-12-05 deps.dev answered
"not found" for the dependency graph of 49 of the 142 PyPI packages the rule
looked at, and my code treats that as a reason to skip. boto3 and pydantic
went that way, httpx too, so the PyPI sample reaches down to rank 142.
Eight days later the same rule missed 1 graph and stopped at rank 62. It
picked 4 different PyPI roots out of 10 and 1 different npm root. The npm
one had a release two days old that deps.dev hadn't resolved yet.

With that second sample, 5 of 7 roots scoring 7 or more pull in a repo below
5, against 3 of 5 here. 42% to 71% of dependency repos count as low, against
37% to 62%. The year-old lockfiles carry 72 distinct flaws, against 112. Fresh
installs have no OSV advisories either way. So the direction holds and the
sizes don't. The tables are in `results/reselect_2026-12-13.md`. Rerunning
the saved 20 roots that day moved the tables by a point or two at most, so
the change comes from the pick and not from eight days of new data.

**deps.dev stops making new graphs.** From 2026-12-14 deps.dev no longer
computes a dependency graph for newly published npm, PyPI, Cargo or Maven
versions. The graphs it already has stay on the API until 2027-05-20 and in
BigQuery after that. Direct requirements are still served, and so are
package metadata, project data and advisories
([google/deps.dev#427](https://github.com/google/deps.dev/issues/427)).
Their reason is that a precomputed graph is one of many valid ones, and a
lockfile or an SBOM is closer to what gets installed. The comparison above
agrees for PyPI, where 4 of 10 trees differ.

What that does to this repo:

- The 20 pinned roots were resolved before the cut-off, so `bear-risk run`
  gives the same tables until May 2027. After that it needs a resolver of
  its own.
- `run --reselect` skips a package when its newest release has no graph.
  From now on that is every package with a new release, so a fresh pick
  drifts toward packages that have stopped releasing. I don't know whether
  the 49 missing graphs on 2026-12-05 had anything to do with this.
- `bear-risk snapshot` takes its npm and PyPI trees from deps.dev and has
  the same problem. Its own resolvers for the other three ecosystems don't.
- The at-scale tables don't rest on deps.dev graphs. The pinned snapshot
  names pip (uv), npm and cargo as its resolvers, and deps.dev never had
  graphs for gems or Go.

`lockfile.py` already does the other thing for the 20 roots: npm and uv
resolve, and the lockfile is read. That isn't wired into root selection or
the snapshot collector yet.

**GUAC.** The demo loads one SBOM, s3fs as locked a year ago, into an
in-memory GUAC with `--add-vuln-on-ingest` and queries `CertifyVuln` over
GraphQL. GUAC finds affected packages at depths 1 to 3, see
`results/guac_demo.md`. GUAC
v1.1.0 doesn't accept CycloneDX 1.7, which current Syft writes by default,
so the demo asks Syft for 1.5.

## At scale (5 ecosystems)

`bear-risk scale` reads the snapshot behind the explorer, collected
2026-12-06 on a cluster. Its metadata names pip (uv), npm and cargo as the
resolvers. For each of PyPI, npm, crates.io, RubyGems and Go it holds the
packages at ranks 1 to 10,000 that resolved, from 8,650 for Go to 9,927 for
crates.io. Lower tiers follow: up to rank 15,000 or so for PyPI and npm, up
to 20,000 and then 40,001 to 50,000 for the other three, and 30,001 to
40,000 for crates.io as well. That makes 13,608 roots for PyPI and 38,480
for crates.io. Every package is matched to Scorecard and OSV.

A root counts if it has a Scorecard and at least 5 dependencies outside its
own repo, one root per repo. That keeps 13% to 26% of the top tier. The
numbers below are for that tier. The others are in
`results/scale_headline.csv`.

| | PyPI | npm | crates.io | RubyGems | Go |
|---|---|---|---|---|---|
| roots | 1,699 | 1,623 | 1,465 | 1,288 | 2,251 |
| has at least one dependency below 5 | 78% | 98% | 97% | 97% | 99% |
| same, for roots scoring 7+ | 76% | 93% | 100% | 87% | 99% |
| median share of a root's dependencies below 5 | 17% | 75% | 42% | 60% | 51% |
| dependency packages with a Scorecard | 70% | 82% | 66% | 58% | 90% |
| has a dependency with a known vulnerability | 3% | 13% | 20% | 10% | 83% |

Shares in this table count packages that have a score. The pilot counts
repos. Counted per repo the crates.io median is 50%, and the other four
move by three points or less.

What the pilot got right, and what it missed:

- "Has at least one low dependency" is nearly useless outside PyPI. It sits
  at 97% or more, so it can't tell ecosystems or projects apart. The share
  of dependencies that are low can: 17% for PyPI against 75% for npm.
- "At least one" is also mostly a measure of tree size. Among PyPI roots
  with 8 dependencies or fewer, 56% have a low one. With more than 17 it is
  98%.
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
  limitations guessed. `Maintained` fails for 15% of PyPI dependency repos
  in the pilot and 47% here.
- "Fresh installs have no known vulnerabilities" does not survive. It was
  true for 20 roots. Here 3% of PyPI roots and 13% of npm roots resolve to
  at least one affected version today.
- Go stands out at 83%. Most of that is golang.org/x: 1,702 of the 1,863
  affected roots carry a flagged golang.org/x module, and for 714 it is the
  only flagged thing they have. Leave those modules out and it is 51%. OSV
  matches whole modules here, so none of this says the vulnerable function
  is ever called.
- Go also picks the oldest version that satisfies every requirement instead
  of the newest, so a Go build behaves like an old lockfile by design. That
  fits the pilot's lockfile result, but I haven't tested it directly.
- Known vulnerabilities climb as packages get less popular: 20% of the most
  downloaded crates.io roots against 63% in the deep tail. Trees get bigger
  on the way down too, a median of 16 dependencies against 34, so part of
  that is size. The share of low dependencies barely moves across tiers.

### Own score against the dependencies' scores

For each root I took the median score of its dependencies and set it
against the root's own score. Top tier only, the table is
`results/scale_own_vs_inherited.csv`.

| | PyPI | npm | crates.io | RubyGems | Go |
|---|---|---|---|---|---|
| rank correlation between the two | 0.06 | 0.38 | 0.03 | 0.02 | 0.41 |
| roots scoring 5+ | 672 | 515 | 339 | 206 | 863 |
| of those, dependencies' median below 5 | 1% | 63% | 33% | 61% | 38% |
| same, without the 10 low repos under most roots | 1% | 59% | 20% | 40% | 24% |
| same, without the 50 | 0% | 53% | 10% | 18% | 19% |
| roots that depend on one of those 10 | 49% | 54% | 91% | 76% | 81% |
| dependencies in the root's own GitHub org | 4% | 7% | 3% | 3% | 8% |
| rank correlation without them | 0.04 | 0.26 | 0.00 | -0.02 | 0.29 |

- In PyPI, crates.io and RubyGems a root's score tells you nothing about
  what it depends on. In npm and Go there is a moderate link. About a third
  of it goes away when I leave out dependencies from the root's own org,
  and those are only 7% to 8% of the dependencies. The rest I can't explain
  yet.
- A root that looks fine and sits on mostly low dependencies is the case
  this project is about. It is rare in PyPI, and in npm and RubyGems it is
  the usual case.
- Where the weakness sits is different. Ten low repos reach 91% of
  crates.io roots, and without the 50 most shared ones the 33% drops to
  10%. RubyGems goes from 61% to 18%, while npm only goes from 63% to 53%.
  npm's low scores are spread over the whole tree, so helping a few shared
  packages would change less there.

10 and 50 are round numbers, I didn't tune them. The table has no intervals
yet, and one scored dependency is enough to put a root in it. The explorer
shows slightly different numbers. Its scatter plots the mid tier too, and
its Go top-10 list has three golang.org/x repos that score 5 or 5.5, which
this table doesn't count as low.

The snapshot has no Scorecard scan dates and no provenance for repo links,
so stale scores and attested links are still pilot-only. So is depth.

### Rebuilding the snapshot

The snapshot above was collected on a cluster with the package managers
themselves, by code that isn't in this repo. `bear-risk snapshot` is a
second collector that needs only public sources and writes the same file
format. For each root it takes the newest release from deps.dev, resolves
the dependency list, drops what lives in the root's own repo, and looks up
the repo link, the Scorecard and the OSV advisories for every package
version.

The dependency list is the hard part and it differs by ecosystem:

- npm and PyPI use deps.dev's resolved graph.
- deps.dev doesn't resolve gems. `gems.py` reads the RubyGems compact index
  and gives each dependency the newest release that fits every requirement
  on it. It doesn't backtrack like bundler and it ignores Ruby version
  limits.
- deps.dev has no Go graphs. `gomod.py` runs `go get` and `go list -deps` in
  a throwaway module, fixed to linux/amd64. Reading go.mod would overcount:
  gin's go.mod names 34 modules and 18 of them get built.
- deps.dev has crates.io graphs, but it returned an error and no graph for
  92 of 200 crates I tried, and the rest disagreed with cargo. `cargo.py`
  makes a throwaway package that depends on the one crate and reads
  `cargo tree` for linux/amd64, without dev dependencies.

Roots default to the ones in the pinned snapshot, so the two can be compared
package by package. `--ranking` takes any list of names instead. The PyPI
and npm ranks in the snapshot are the two ranking files in `inputs/`. The
other three follow packages.ecosyste.ms: total downloads for crates.io and
RubyGems, number of dependent repos for Go, which has no download counts.

`bear-risk compare` puts a rebuilt snapshot next to the pinned one. This run
is 200 roots per ecosystem and 60 for Go, every k-th root down the ranking,
built on 2026-12-12. That is six days after the pinned snapshot.

| | PyPI | npm | crates.io | RubyGems | Go |
|---|---|---|---|---|---|
| roots resolved | 184 of 200 | 186 of 200 | 196 of 200 | 189 of 200 | 59 of 60 |
| same release as the snapshot | 87% | 91% | 91% | 97% | 93% |
| roots with any dependency | 132 | 114 | 174 | 129 | 38 |
| of those, identical dependency names | 86% | 64% | 47% | 77% | 95% |
| of those, mean overlap of names | 95% | 80% | 91% | 96% | 97% |
| same score, package versions in both | 89% | 94% | 92% | 91% | 81% |
| roots that pass the rule on both sides | 44 | 43 | 49 | 15 | 15 |
| has a dependency below 5, rebuilt | 75% | 95% | 100% | 93% | 100% |
| same roots in the snapshot | 77% | 98% | 100% | 93% | 100% |
| has a vulnerable dependency, rebuilt | 9% | 26% | 41% | 13% | 80% |
| same roots in the snapshot | 9% | 23% | 45% | 20% | 80% |

Roots with no dependencies on either side are left out of the two overlap
rows, since they would all count as a perfect match. The last four rows
only count roots that pass the rule from the top of this section in both
snapshots. That is 15 to 49 roots per ecosystem, so one root is 2 to 7
points. They come from every popularity tier, which is why the vulnerable
shares are higher than in the top-tier table. The full table is
`results/snapshot_compare.csv`.

- Go comes out closest. PyPI and RubyGems share 95% of the names or more on
  average.
- npm is further off. npm's own lockfile includes peer dependencies and the
  optional per-platform packages, and deps.dev leaves those out.
- crates.io is close on the answers but fewer than half the trees are
  identical. Where they differ the snapshot usually has a few more crates.
  I don't know why yet. Features switched on by other crates resolved in
  the same cargo run would do it.
- Some scores differ. Scorecard scanned again on 2026-12-07, between the
  two collections.
- The comparison also found a bug in my pilot, the case-sensitive Scorecard
  lookup described under "What came out".

A full rebuild is the same command without `--limit`. I haven't run one.
The sample took under an hour, but the 60 Go roots downloaded 3.9 GB of
modules and the 200 crates 2.9 GB, so the full lists are a job for a
cluster.

## Limitations

- The pilot is 20 roots, all near the top of the download charts. The
  bigger snapshot shows it understates inherited risk.
- The PyPI roots were picked on a day when deps.dev had no graph for a third
  of the candidates, so the most downloaded packages are missing from the
  sample. Picking again changes 5 of the 20 roots.
- deps.dev stopped computing new graphs on 2026-12-14. The pilot runs on
  its pinned roots until 2027-05-20. Picking new roots, or rebuilding npm
  and PyPI trees, needs a resolver of its own after that.
- The code that collected the pinned 5-ecosystem snapshot is not in this
  repo. `bear-risk snapshot` is a separate collector that has only been run
  on a sample. The snapshot files are pinned by hash in
  `inputs/depstudy-snapshot.json`.
- The gem resolver is greedy. Where bundler would backtrack it can pick a
  different release or give up.
- A Scorecard filed under a differently-cased name is only found when
  deps.dev has a project record for the repo.
- crates.io dependency lists include build-time dependencies.
- Scorecard's BigQuery dataset is gone since the move off GCP, so this uses
  the REST API one repo at a time. The weekly scan only reaches part of the
  listed repos, and some results here are over three months old.
- deps.dev PyPI graphs drop dependencies behind environment markers, and
  deps.dev has no Go graphs, so the pilot leaves Go out.
- Repo links come from deps.dev. 56 of 98 are unverified metadata and some
  will be wrong.
- Scorecard is a heuristic about visible practices. It says nothing about
  code quality, and a finished tiny package can score low for good reasons.
  Zahan et al.'s models explained 9% to 12% of the variance in
  vulnerability counts, and packages with a higher aggregate score had more
  reported vulnerabilities, not fewer.
- A score describes the repo as it is today. Here it gets attached to
  versions locked a year ago and to the old versions Go selects.
- Fresh against year-old is not a fair race. Today's releases haven't had a
  year to collect advisories yet.
- OSV matches package versions. Nothing here checks whether the vulnerable
  code is reachable.
- In the lockfile depth table a flaw found at two depths counts in both
  rows, so the rows add up to more than 112.
- The intervals in `results/scale_headline.csv` treat roots as independent.
  They share dependencies, so the real uncertainty is wider.
- Branch-Protection has no result for 21% to 34% of dependency repos, and a
  check with no result is never counted as failing.
- The lockfile step lets uv build source-only packages to read their
  metadata, and that runs their build code. Use a container if you don't
  trust the packages.
- Nothing here claims cause and effect.
- The year-old lockfile uses one date and one platform, macOS with Python 3.12.

## Open design questions (draft notes)

- **Sampling.** Download rank is easy to reproduce but leans toward well-run
  packages. Next: add a random stratum from deps.dev or ecosyste.ms, and try
  Criticality Score once its issue-count bug is fixed
  (ossf/criticality_score#842). A missing graph should mean "try the
  previous release" or "ask again tomorrow", not "skip". Save the pick with
  the data, as `inputs/pilot-roots.csv` does now.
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
maintainers. The tables only count things. Names of dependencies and their
repos stay in the local `data/` folder. The 20 roots are named in
`inputs/pilot-roots.csv`, and the Syft and GUAC outputs name the roots they
ran on. Only vulnerabilities already public in OSV are used.

The explorer is different on purpose: it lets you look up a package by
name, because that is what a maintainer checking their own project needs.
Right now it also lists the 14 weak packages that the most projects share,
by name. That goes against the rule above. Whether it should stay is one of
the open questions, and I haven't settled it.

## Layout

```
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
  snapshot.py        rebuild that snapshot from public sources, compare
  gems.py            RubyGems resolver
  gomod.py           Go resolver, runs the go tool
  cargo.py           crates.io resolver, runs cargo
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
