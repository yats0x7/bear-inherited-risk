# The 20-root pilot

20 popular packages, 10 from npm and 10 from PyPI. The code walks their
dependency trees and compares each package's own OpenSSF Scorecard with the
repos it pulls in. It also asks OSV about known vulnerabilities twice. Once
for a fresh install, once for a lockfile that is a year old.

It is small on purpose. Every number here can be checked by hand, and it is
where I found out which data holds up and which falls apart.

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
"Fair reporting" in the README.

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
  was resolved with uv, npm, cargo, bundler and go
  (`collector/cluster/resolve.py`).

`lockfile.py` already does the other thing for the 20 roots: npm and uv
resolve, and the lockfile is read. That isn't wired into root selection or
the snapshot collector yet.

**GUAC.** The demo loads one SBOM, s3fs as locked a year ago, into an
in-memory GUAC with `--add-vuln-on-ingest` and queries `CertifyVuln` over
GraphQL. GUAC finds affected packages at depths 1 to 3, see
`results/guac_demo.md`. GUAC
v1.1.0 doesn't accept CycloneDX 1.7, which current Syft writes by default,
so the demo asks Syft for 1.5.
