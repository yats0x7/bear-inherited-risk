# Research log

I write every step here: what I ran, what I got, and what I think it means so
far. Newest entry is at the bottom. If a later step proves an earlier one wrong,
I say so in the later entry and leave the old one as it was.

---

## 1. First look with public APIs (5 Dec 2026)

**What I ran**

`exploration/mini_pipeline.py` on three PyPI packages. For one package it gets
the dependency list from deps.dev, the source repo of each dependency, the
Scorecard score of that repo, and known vulnerabilities from OSV.

```
python3 exploration/mini_pipeline.py requests 2.31.0
python3 exploration/mini_pipeline.py sympy 1.13.3
python3 exploration/mini_pipeline.py flask 3.0.0
```

**What I got**

| Package | Own score | Dependencies (score) |
|---|---|---|
| requests 2.31.0 | 8.2 | certifi 6.3, idna 8.5, urllib3 8.6, charset-normalizer none |
| sympy 1.13.3 | 5.7 | mpmath 4.7 |
| flask 3.0.0 | 7.1 | click 7.4, werkzeug 6.0, jinja2 5.9, markupsafe 5.6, itsdangerous 5.4, blinker none |

**What I think so far**

- The effect exists even in three packages. Flask is 7.1 but four of its six
  dependencies are between 5.4 and 6.0.
- Some dependencies have no Scorecard result at all (charset-normalizer, blinker).
  Missing data is going to be a real part of this.
- Mapping a package to its repo is fragile. Scorecard did not know
  `mpmath/mpmath`, only the old address `fredrik-johansson/mpmath`.
- The score for requests was 8.2 in deps.dev and 7.7 in the Scorecard API on the
  same day. I have to pick one source and write down the date.
- deps.dev resolved requests 2.31.0 (from 2023) with today's newest dependencies.
  So "which version of the dependency" is a decision, not a given.

---

## 2. Running Scorecard myself (5 Dec 2026)

**What I ran**

- The Scorecard GitHub Action (v2.6.0, example workflow from the action's README)
  on an empty test repo.
- Scorecard v5.7.0 in Docker on a real project I work on,
  `nst-sdc/Open-Source-Tracker-NST`.

**What I got**

- Empty test repo: 4.2. A new repo gets 0 on Maintained for its first 90 days,
  and 0 on License, Security-Policy and Branch-Protection until you add them.
- My project: 4.5. It got 10 on Maintained and CI-Tests, and 0 on
  Vulnerabilities with 48 known advisories in its dependencies.
- A repo that runs the action itself gets 18 checks. Repos that are only scanned
  by the weekly Scorecard job get fewer.

**What I think so far**

- My own project is an example of the research question: actively maintained,
  CI on every PR, and 48 dependency vulnerabilities.
- The Vulnerabilities check inside Scorecard uses OSV data. So "Scorecard score"
  and "OSV vulnerabilities" are not two independent measurements. If I compare
  them I should either drop that check from the score or compare check by check.
- The number of checks is not the same for every repo, so comparing total scores
  between repos is not fully fair. Comparing single checks is safer.

---

## 3. Syft and GUAC on one repo (5 Dec 2026)

**What I ran**

- Syft 1.57.2 on the same project, output as SPDX JSON.
- GUAC v1.1.0 (demo compose, in memory). Ingested the SBOM, let its deps.dev
  collector and OSV certifier run.
- `exploration/guac_report.py`, which asks GUAC for every package: its repo, the
  repo's Scorecard result, and its vulnerabilities.

**What I got**

- SBOM: 207 packages (139 Rust, 57 npm, 9 GitHub Actions).
- After GUAC: npm 57 packages, 40 with a Scorecard result, median 6.8.
  Rust 392 packages, 304 with a result, median 4.6.
- Low score and known vulnerability together: source-map-js (2.8), atty (2.3),
  fxhash (1.8).

**What I think so far**

- The full tool chain from the mentorship description works on my machine.
- GUAC's collector added packages that are not in my lockfile. Cargo.lock has
  140 packages, the graph had 392. So numbers taken straight from GUAC count
  things I do not ship. The lockfile or SBOM has to stay the source of truth for
  "what is a dependency".
- Syft left out dev dependencies (57 of 505 npm lockfile entries). Whether dev
  dependencies count as inherited risk has to be decided and written down.
- My report joined by package name, not version, so its vulnerability counts
  were too high. The real pipeline must join on name and version.
- Three tools gave three different vulnerability counts for the same repo.
  Scope differences, not errors, but a report must say which scope it uses.

---

## 4. Decisions for the pilot (6 Dec 2026)

I fixed these before running the pilot so I cannot tune them to get a nicer
result afterwards.

| Decision | Choice | Why |
|---|---|---|
| Ecosystems | PyPI, npm, crates.io | Three with different habits, all covered by deps.dev, Scorecard and OSV |
| Sample | 100 most downloaded packages per ecosystem | Simple and repeatable. Only a pilot size |
| Version | Newest release that deps.dev has resolved, at most 180 days older than the latest | See entry 5 |
| Dependencies | The resolved graph from deps.dev, direct and indirect | Same resolver for all three ecosystems |
| "External" dependency | Its repo is different from the root's repo | A package in the same repo is not inherited from someone else |
| Scorecard source | api.scorecard.dev first, deps.dev copy if missing, and I record which | One main source, fallback is visible |
| Vulnerabilities | OSV, by exact package version | Only public advisories |
| Well-scored | score >= 7.0 | |
| Low-scoring | score < 5.0 | |
| Failing check | check score 0 to 3. -1 is left out | -1 means Scorecard could not tell |
| Missing data | Never filled in. Counted and reported separately | |

Not decided yet: whether to drop the Vulnerabilities check from the score
(entry 2), and how to treat dev dependencies (entry 3).

---

## 5. Pilot collection, and what broke (6 Dec 2026)

**What I ran**

```
python3 sample.py 100
python3 collect.py
```

**What I got, first try**

Only 199 of 300 packages resolved. deps.dev returned 404 for the dependency
graph of the newest release of 101 packages. boto3, packaging, certifi and idna
were all in that list.

**What I changed**

1. If the newest release has no graph, use the newest older release that has
   one. This got 290 of 300. But then I checked how old those releases were:
   one was 3,035 days older than the latest (futures-util 0.2.1 instead of
   0.3.34). That is not the current package any more.
2. So I limited the fallback to releases at most 180 days older than the latest.

**What I got, final**

| | PyPI | npm | crates.io |
|---|---|---|---|
| Resolved | 99 / 100 | 95 / 100 | 63 / 100 |

Totals: 598 package versions, 589 with a source repo, 411 repos, 339 with a
Scorecard result, 14 package versions with a known vulnerability.

**What I think so far**

- deps.dev is behind the registries. A study that says "latest version" is
  really studying "latest version deps.dev has resolved". I record both versions
  for every package.
- crates.io through deps.dev is not reliable right now. 37 of the 100 most
  downloaded crates have no graph, and deps.dev's own error for most of them is
  "no candidates found" for a dependency (for example `bytes/^1` for tokio,
  hyper and http). The missing ones are not random: it is the async and web
  stack. So the crates.io numbers below are biased and I do not trust them yet.
  Next step for Rust is to resolve dependencies from crates.io directly.
- Some of the failing requirements are dev dependencies (trybuild). So deps.dev
  seems to include dev dependencies for Rust. I need to check if that is true
  for the graphs that did resolve.

---

## 6. Pilot results (6 Dec 2026)

**What I ran**

```
python3 analyze.py
```

**What I got**

Coverage:

| | PyPI | npm | crates.io |
|---|---|---|---|
| Roots with a Scorecard result | 77 / 99 | 90 / 95 | 58 / 63 |
| Roots with a score and at least one external dependency | 32 | 35 | 39 |
| Dependency links with a Scorecard result | 84% | 81% | 81% |
| Median root score | 6.7 | 4.2 | 5.0 |

Question 1, checks failing most often (share of scored repos):

| PyPI | npm | crates.io |
|---|---|---|
| CII-Best-Practices 88% | Branch-Protection 98% | CII-Best-Practices 100% |
| Branch-Protection 76% | CII-Best-Practices 98% | SAST 94% |
| SAST 64% | Fuzzing 98% | Branch-Protection 87% |
| Pinned-Dependencies 54% | SAST 90% | Pinned-Dependencies 82% |
| Signed-Releases 54% | Pinned-Dependencies 78% | Fuzzing 80% |

Question 2, roots that have at least one low-scoring (< 5.0) external dependency:

| | PyPI | npm | crates.io |
|---|---|---|---|
| Well-scored roots (>= 7.0) | 6 / 15 | 2 / 3 | 2 / 3 |
| All scored roots with dependencies | 9 / 32 (28%) | 29 / 35 (83%) | 33 / 39 (85%) |
| With a dependency that has a known vulnerability | 0 / 32 | 1 / 35 | 8 / 39 |

Question 3, weak packages that most roots depend on: h11 and six (PyPI),
ansi-regex and get-east-asian-width (npm), quote and cfg-if (crates.io).

**What I think so far**

These numbers are too small to be a result. What the pilot really showed:

- **The sample is wrong for this question.** The most downloaded packages are
  mostly small libraries at the bottom of the tree (six, idna, semver, debug).
  Only about a third of them have any external dependency. For question 2 I
  ended with 15, 3 and 3 well-scored roots. Nothing can be claimed from that.
  The sample has to be projects that sit higher up: applications and
  frameworks, or at least packages with a minimum number of dependencies.
- **The ecosystems are very different at the top.** Median score of the most
  downloaded packages is 6.7 on PyPI and 4.2 on npm. With a fixed 7.0 line
  almost no npm package counts as well-scored. A fixed threshold may hide more
  than it shows. Comparing a root with its own dependencies (the gap) could be
  fairer than one cut-off for all ecosystems.
- **Known vulnerabilities are rare when you resolve to the newest versions.**
  No PyPI root had one. That is expected: newest versions are patched. So the newest
  resolution gives a lower bound. What users really have installed is older.
- **Some checks fail for almost everyone.** CII-Best-Practices and SAST fail in
  64% to 100% of repos. A check that nearly all repos fail cannot separate good
  from weak. The useful checks are the ones in the middle.
- **Missing scores are about one in five dependency links** in every ecosystem.

**Next**

1. Change the sample to roots that have dependencies, and make it much bigger.
2. Resolve Rust dependencies from crates.io so that ecosystem is not biased.
3. Recompute scores without the Vulnerabilities check and see if results move.
4. Add uncertainty (confidence intervals) before stating any percentage.
5. Load the snapshot into GUAC and check that it gives the same counts.

---

## 7. Decisions for the bigger run (6 Dec 2026)

The pilot showed the sample was wrong (entry 6). These are the changes, written
down before I run anything.

| Decision | Pilot | Now | Why |
|---|---|---|---|
| Sample size | 100 per ecosystem | 2,000 most downloaded per ecosystem | Enough roots left after filtering |
| Which roots are analysed | all | only roots with at least 5 external dependencies | A root with no dependencies cannot inherit anything. 5 is a round number I picked, I will also show 1 and 10 |
| Well-scored, main definition | >= 7.0 | >= 7.0 (unchanged) | So pilot and full run can be compared |
| Well-scored, second definition | none | top quarter of root scores inside the same ecosystem | Median scores differ a lot between ecosystems, a fixed line is unfair to npm |
| Low-scoring, second definition | none | bottom quarter of all scored repos in that ecosystem | Same reason |
| Uncertainty | none | 95% Wilson interval on every percentage | So small groups are visible as small |

Everything else stays as in entry 4.

What I expect, so I can be proven wrong: most well-scored roots with 5 or more
dependencies will have at least one low-scoring dependency, in all three
ecosystems, and the share will be highest in npm because trees are deepest there.

Rust: I run it through deps.dev again first, to see how many of 2,000 resolve.
If it is still around 60% I will report Rust separately and not mix it into the
main numbers.

One more decision, added while the collection was still running and before I
saw any number from it:

"At least one low-scoring dependency" goes up by itself when a project has more
dependencies. With 50 dependencies almost anyone has one weak one. So that
percentage alone proves little. I add three things:

- What share would have a low-scoring dependency **by chance**, if each
  dependency was drawn at random from the scored repos of that ecosystem.
- The **share** of a root's dependencies that are low-scoring, compared between
  well-scored roots and the rest.
- The **rank correlation** (Spearman) between a root's score and the median
  score of its dependencies, with a bootstrap interval.

If well-scored roots choose better dependencies, the correlation is clearly
positive and their share of weak dependencies is lower. If a good score says
nothing about what is underneath, the correlation is near zero. That is the
real test of the research question.

---

## 8. The bigger collection (6 Dec 2026)

**What I ran**

```
python3 sample.py 2000
python3 collect.py
```

Under 20 minutes. Every API answer is cached, so a rerun takes seconds.

**What I got**

| | PyPI | npm | crates.io |
|---|---|---|---|
| Sampled | 2,000 | 2,000 | 2,000 |
| Dependency graph resolved | 1,950 (98%) | 1,946 (97%) | 1,223 (61%) |
| Used an older release because the newest had no graph | 615 | 430 | 149 |
| Root has a Scorecard result | 1,348 | 1,635 | 905 |
| With a score and at least 5 external dependencies | 466 | 414 | 536 |

In total: 7,839 package versions, 7,566 with a source repo, 4,344 repos, 3,339
with a Scorecard result, 189 package versions with a known vulnerability.

Where the scores came from: 2,847 from api.scorecard.dev, 492 from the deps.dev
copy, 1,005 repos have none. 564 of the 3,339 scores are older than 90 days, and
almost all of those are the deps.dev copies.

I checked five scores by hand against the live Scorecard API (six, debug,
quote, filelock, wrapt). The four that the API has were identical. wrapt is not
in the API, its score is from deps.dev.

**What I think so far**

- Rust did not get better with a bigger sample: 61% resolved, and 683 of the 777
  failures are the same deps.dev "no candidates found" error. As decided in
  entry 7, Rust is reported separately and I do not mix it into the main claims.
- A third of the most downloaded PyPI packages have no Scorecard result at all.
  Before asking about dependencies, a lot of important roots cannot be scored.
- Many roots live in the same repository: 118 npm roots are babel, 52 PyPI roots
  are google-cloud-python, 42 are the Azure SDK. They share one score and
  similar dependencies, so they are not separate observations. I did not plan
  for this in entry 7. See entry 9.

---

## 9. Results of the bigger run (6 Dec 2026)

**What I ran**

```
python3 analyze.py 5 one-per-repo              > results/main.txt
python3 analyze.py 5                           > results/all-roots.txt
python3 analyze.py 1 one-per-repo              > results/min-1-dep.txt
python3 analyze.py 10 one-per-repo             > results/min-10-deps.txt
python3 analyze.py 5 one-per-repo fresh-only   > results/fresh-scores-only.txt
```

**A change I made after seeing data, and why**

My first run used every root. PyPI showed a rank correlation of 0.35 between a
root's score and its dependencies' scores. Then I saw how many roots share a
repository (entry 8), kept only the most downloaded qualifying root of each
repository, and the PyPI correlation fell to 0.04. So the 0.35 was mostly the
same few big repositories counted many times.

"One root per repository" is now the main analysis. I am saying openly that I
chose this after looking at results. Both versions are in `results/`.

**What I got** (main analysis: at least 5 external dependencies, one root per
repository; numbers in brackets are 95% intervals)

| | PyPI | npm | crates.io (biased, see entry 8) |
|---|---|---|---|
| Roots analysed | 310 | 270 | 415 |
| Median external dependencies | 10 | 15 | 19 |
| Median root score | 5.3 | 3.9 | 3.9 |
| Median dependency score | 6.6 | 3.8 | 5.0 |
| Dependency links with a Scorecard result | 85% | 78% | 83% |

Question 1. Checks that fail (score 0 to 3) in most scored repos:

| Check | PyPI | npm | crates.io |
|---|---|---|---|
| CII-Best-Practices | 96% | 99% | 100% |
| Branch-Protection | 80% | 94% | 94% |
| Fuzzing | 79% | 98% | 87% |
| SAST | 75% | 88% | 96% |
| Pinned-Dependencies | 70% | 77% | 90% |
| Token-Permissions | 68% | 79% | 80% |
| Security-Policy | 54% | 43% | 84% |
| Code-Review | 49% | 77% | 62% |
| Maintained | 35% | 74% | 67% |

Question 2. Hidden dependency risk:

| | PyPI | npm | crates.io |
|---|---|---|---|
| Well-scored roots (>= 7.0) | 59 | 21 | 11 |
| ... with at least one dependency below 5.0 | 68% [55-78] | 90% [71-97] | 100% [74-100] |
| All analysed roots with at least one dependency below 5.0 | 70% [65-75] | 97% [95-99] | 99% [98-100] |
| Roots with at least one dependency that has no score | 69% | 65% | 83% |
| Roots with a dependency that has a known vulnerability | 9% [7-13] | 7% [5-11] | 32% [28-37] |
| Share of a root's dependencies below 5.0, well-scored roots | 12% | 42% | 30% |
| Share of a root's dependencies below 5.0, other roots | 15% | 63% | 37% |
| Rank correlation, root score vs median dependency score | 0.04 [-0.08 to 0.16] | 0.36 [0.23 to 0.48] | 0.05 [-0.05 to 0.16] |

Question 3. Shared weak points (packages below 5.0 or with a known vulnerability):

| | PyPI | npm | crates.io |
|---|---|---|---|
| Different weak packages found | 259 | 733 | 573 |
| Roots reached by the 10 most shared weak packages | 43% [38-49] | 31% [26-37] | 92% [89-94] |
| Most shared | six (42 roots), h11 (39) | function-bind (81), hasown (80), gopd (79) | quote (311), cfg-if (216), ryu (155) |

**Did the other versions agree?**

| Check | What changed |
|---|---|
| Every root, not one per repository | PyPI correlation 0.35 instead of 0.04. npm 0.19 instead of 0.36. Percentages for "at least one low dependency" move by a few points only |
| At least 1 dependency instead of 5 | "At least one low dependency" drops (PyPI 51%, npm 85%), as expected with smaller trees. Correlations stay: PyPI 0.10, npm 0.35, Rust 0.05 |
| At least 10 dependencies | Goes up (PyPI 88%, npm 99%). Correlations: PyPI 0.14, npm 0.28, Rust 0.05 |
| Scores older than 90 days treated as missing | PyPI 71%, npm 97%, Rust 99%. Correlations 0.00, 0.29, 0.07 |

**What I think so far**

1. **In PyPI and Rust, a root's Scorecard score says almost nothing about the
   scores of what it depends on.** The correlation is near zero and the interval
   includes zero, in every version of the analysis. In npm there is a moderate
   positive link (about 0.3), also in every version. I did not expect the
   ecosystems to differ like this.
2. **Most projects with a real dependency tree have at least one low-scoring
   dependency**, and well-scored projects are not clearly better: 68% against
   70% in PyPI, 90% against 97% in npm. My prediction in entry 7 was right about
   "most" and about npm being higher than PyPI.
3. **Well-scored roots do have a somewhat smaller share of weak dependencies in
   npm** (42% against 63%). In PyPI the difference is small (12% against 15%).
4. **Weak dependencies are concentrated.** Ten packages reach 43% of the PyPI
   roots and 31% of the npm roots. Helping a short list of packages would
   improve a large part of the ecosystem. This is the most practical finding.
5. **Missing scores are not a side issue.** Two thirds of roots have at least one
   dependency with no Scorecard result. Any "share of low-scoring dependencies"
   is a lower bound.
6. **Some checks cannot tell projects apart.** CII-Best-Practices fails in 96% to
   100% of repos. The checks with spread are Maintained, Code-Review and
   Security-Policy.

**What is still weak, and I should not overclaim**

- The "by chance" comparison from entry 7 did not work. It predicted 98% where
  I observed 70% (PyPI), because popular dependencies score better than a
  random repo. The idea was right but my baseline was too simple. I leave the
  numbers in the result files and do not use them.
- Well-scored groups are small: 59, 21 and 11 roots. The intervals are wide.
- A Scorecard score is about practices, not about being safe. "Low-scoring" is
  not "dangerous".
- Dependencies are the ones deps.dev resolves today, without dev dependencies
  for PyPI and npm. Rust graphs may include dev and platform-only dependencies
  (winapi shows up in 108 roots).
- The sample is the most downloaded packages. It says nothing about small or
  new projects.
- I have not yet removed the Vulnerabilities check from the score (entry 2).
  That check is only present for 41 of 756 PyPI repos, so the effect should be
  small, but it is not tested.

**Next**

1. Remove the Vulnerabilities check from the score and rerun.
2. Fix Rust by resolving from crates.io, or drop it and add another ecosystem.
3. Load the snapshot into GUAC and check the counts match.
4. Look at the ten most shared weak packages one by one: which checks they fail
   and how hard each would be to fix.

---

## 10. Scaling up five times, as a test of entry 9 (6 Dec 2026)

**What I am about to run**

```
python3 sample.py 10000
python3 collect.py 10000
```

The 10,000 most downloaded packages per ecosystem, same code, same definitions,
same main analysis (at least 5 external dependencies, one root per repository).
Nothing is tuned between the two runs. Each run now has its own folder
(`data/snapshot-2000`, `data/snapshot-10000`) so the old numbers stay checkable.

**Why**

The 2,000 run gave results, but the well-scored groups were small (59, 21, 11)
and the sample was only the very top. If the findings are real they should
still be there with five times more packages, going further down the
popularity list.

**What I expect, written before the run**

- PyPI: correlation between root score and dependency scores stays near zero
  (inside -0.1 to 0.15).
- npm: stays clearly positive (0.2 to 0.5).
- "At least one low-scoring dependency" stays around 70% for PyPI and above 90%
  for npm.
- The ten most shared weak packages reach a smaller share of roots than in the
  2,000 run, because less popular roots use more varied dependencies.

If any of these fails I will say so in the next entry.

---

## 11. Checking deps.dev against the real package managers (6 Dec 2026)

Until now every dependency list came from deps.dev. Entry 5 and 8 showed it lags
and fails for a lot of Rust. So I wanted to know how far its lists are from
what pip, npm and cargo really resolve.

**What I ran**

`cluster/resolve.py` on a k3s cluster (one 24-core node), as three Kubernetes
jobs. For each package it asks the real package manager for the resolved
dependency set, without installing or running any package code:

- pip: `pip install --dry-run --only-binary=:all: --report`
- npm: `npm install --package-lock-only --ignore-scripts --omit=dev`
- cargo: `cargo generate-lockfile`, then `cargo metadata --filter-platform` to
  mark which dependencies are not used on Linux

First a test with 18 packages per ecosystem: 12 that deps.dev resolved and 6
that it could not.

**What I got**

- All 54 resolved, including the 18 deps.dev had no graph for (pyyaml, syn,
  hashbrown, quote, cross-spawn ...).
- PyPI and npm: same number of dependencies as deps.dev for all 24 comparable
  packages. Only some versions differ, because the package manager resolves
  today and deps.dev resolved earlier.
- Rust: very different.

| Crate | cargo | deps.dev |
|---|---|---|
| itertools 0.15.0 | 1 | 81 |
| unicode-ident 1.0.27 | 0 | 53 |
| getrandom 0.4.3 | 3 | 36 |
| proc-macro2 1.0.107 | 1 | 15 |
| memchr 2.8.3 | 0 | 9 |
| regex-syntax 0.8.11 | 0 | 6 |
| cfg-if 1.0.5 | 0 | 1 |

**What I think so far**

- **The Rust numbers in entries 6 and 9 are wrong and I withdraw them.** deps.dev
  counts far more dependencies for a crate than cargo gives a user of that
  crate. The likely reason is dev dependencies and optional features being
  included, which I already suspected in entry 5. itertools does not make
  anyone depend on 81 packages.
- PyPI and npm lists from deps.dev look right on this small test. The bigger
  run will say how often they differ.
- From now on the package manager is the source for dependencies, in all three
  ecosystems, at the newest release. deps.dev stays only for mapping a package
  to its repository. This also removes the "older release" fallback from
  entry 5.

**Next**

Run this for all 10,000 packages per ecosystem, then build Syft SBOMs from the
lockfiles.

---

## 12. The 10,000 run: did entry 9 hold? (6 Dec 2026)

**What I ran**

```
python3 sample.py 10000
python3 collect.py 10000
SNAPSHOT=10000 python3 analyze.py 5 one-per-repo > results/10000/main.txt
```

Same code and definitions as the 2,000 run. Dependencies still from deps.dev
here, so Rust is left out of this entry (entry 11).

**What I got**

38,782 package versions, 18,319 repositories, 12,710 with a Scorecard result.

| | PyPI 2,000 | PyPI 10,000 | npm 2,000 | npm 10,000 |
|---|---|---|---|---|
| Roots analysed (one per repo, >= 5 deps) | 310 | 1,671 | 270 | 1,396 |
| Well-scored roots (>= 7.0) | 59 | 148 | 21 | 118 |
| Root has a Scorecard result | 69% | 58% | 84% | 80% |
| Roots with a dependency below 5.0 | 70% | 78% [75-79] | 97% | 98% [97-99] |
| Same, well-scored roots only | 68% | 76% [68-82] | 90% | 93% [87-97] |
| Share of low deps: well-scored / others | 12% / 15% | 14% / 17% | 42% / 63% | 45% / 64% |
| Rank correlation root vs dependencies | 0.04 | 0.05 [-0.00 to 0.09] | 0.36 | 0.40 [0.35 to 0.45] |
| Roots with a known-vulnerable dependency | 9% | 12% | 7% | 21% |
| Roots reached by the 10 most shared weak packages | 43% | 47% [45-50] | 31% | 49% [46-51] |

**My predictions from entry 10**

| Prediction | Result |
|---|---|
| PyPI correlation stays inside -0.1 to 0.15 | Yes, 0.05 |
| npm correlation stays between 0.2 and 0.5 | Yes, 0.40 |
| "At least one low dependency" around 70% PyPI, above 90% npm | Yes for npm (98%). PyPI is 78%, higher than I said |
| The ten most shared weak packages reach a smaller share | **No, wrong.** It went up: 43% to 47% in PyPI, 31% to 49% in npm |

**What I think so far**

- The two main findings held on five times more data, with much tighter
  intervals. In PyPI a root's score does not predict its dependencies' scores
  (0.05). In npm it does, moderately (0.40).
- I was wrong about concentration. Less popular projects do not use more
  varied weak dependencies. They lean on the same few even more. six is under
  264 of 1,671 PyPI roots, function-bind under 277 of 1,396 npm roots. This
  makes the "short list of packages to help" finding stronger, not weaker.
- Going down the popularity list, fewer roots have a Scorecard result at all
  (PyPI 69% to 58%). The further from the top, the less can be measured.
- Known-vulnerable dependencies are more common further down (npm 7% to 21%).

A small thing I fixed on the way: two runs of `analyze.py` printed tied rows in
a different order. The numbers were the same. It now sorts ties by name so the
result files are identical every time.

## 13. Dependency lists from the real package managers, on the cluster

Entry 11 showed that deps.dev lists for Rust are wrong, so I stopped trusting a
third party for the dependency lists and asked the package managers themselves.

**What I ran**

Same 10,000 packages per ecosystem as entry 12, on a 24 core node of our
college cluster (`cluster/`). For each package, the newest release:

- PyPI: `uv pip compile --no-build`
- npm: `npm install --package-lock-only --ignore-scripts --omit=dev`
- crates.io: `cargo generate-lockfile`, then `cargo metadata` filtered to Linux x86_64

None of these run code from the packages. That was a rule for me, the cluster
is shared. After that Syft made one SPDX SBOM per package from the lock file,
and `enrich.py` joined everything with repositories, Scorecard results and OSV.

**Problems on the way**

- pip's `--dry-run --report` downloads every wheel. It got stuck on torch-sized
  files. uv only reads metadata, so I switched.
- 16 cargo workers ran no faster than one. They all waited on one cache lock.
  Each worker has its own `CARGO_HOME` now.
- GUAC's Postgres would not start on the node (Ubuntu 26.04, AppArmor blocks
  signals inside containers). I did not turn AppArmor off on a shared machine.
  GUAC runs with its in-memory store instead.

**What I got**

| | PyPI | npm | crates.io |
|---|---|---|---|
| Resolved | 9,336 | 9,787 | 9,927 |
| Main reason for failing | 663 have no wheel | 213 npm errors | slow downloads, requirements that cannot be met |
| Package versions seen | 44,356 in total, 42,654 with a source repository |
| Repositories | 19,390, of which 12,894 have a Scorecard result |

**What I think so far**

- 663 PyPI packages (psycopg2, pyspark, docopt...) only ship source. Reading
  their dependencies means running their build, which I will not do. So PyPI
  is missing about 7% of the sample and those are probably older packages.
- The Rust lists include build-time dependencies (quote, autocfg, pkg-config).
  They do not end up in the binary but they do run on the developer's machine,
  so I keep them. Worth saying clearly in any write-up.

## 14. Results with real dependency lists, and the first Rust numbers

**What I ran**

`SNAPSHOT=10000pm python3 analyze.py 5 one-per-repo`, same definitions as
before. Results in `results/10000pm/`.

**What I got**

| | PyPI deps.dev | PyPI pip | npm deps.dev | npm npm | crates.io cargo |
|---|---|---|---|---|---|
| Analysed roots | 1,671 | 1,699 | 1,396 | 1,623 | 1,465 |
| At least one dependency below 5.0 | 78% | 78% [75-79] | 98% | 98% [97-98] | 97% [96-98] |
| Same, well-scored roots only | 76% | 76% [69-82] | 93% | 93% [87-96] | 100% [94-100] (58 roots) |
| Rank correlation root vs dependencies | 0.05 | 0.05 [0.01 to 0.10] | 0.40 | 0.37 [0.32 to 0.41] | 0.03 [-0.02 to 0.08] |
| Known-vulnerable dependency | 12% | 3% [2-4] | 21% | 13% [12-15] | 20% [18-22] |
| Reached by the 10 most shared weak packages | 47% | 49% [46-51] | 49% | 55% [53-57] | 90% [89-92] |

Most shared weak packages: six (259 roots), h11, setuptools in PyPI. debug
(373), function-bind, hasown in npm. quote (929 of 1,465), cfg-if (709),
autocfg in crates.io.

With scores older than 90 days treated as missing the picture is the same
(correlations 0.05, 0.36, 0.05).

**What I think so far**

- The main findings did not move when I changed the source of the dependency
  lists. Two independent sources, same answer. That is the strongest check so
  far.
- Rust looks like PyPI, not like npm: a crate's score says nothing about its
  dependencies' scores (0.03).
- Rust is far more concentrated than the other two. Ten weak packages sit
  under 90% of the analysed crates, quote alone under 63%. If someone wanted
  to raise the floor of a whole ecosystem with little work, this is the list.
- The known-vulnerability numbers did change, a lot (PyPI 12% to 3%). The
  package managers pick the newest allowed version of each dependency, and
  deps.dev had older resolutions. So that number depends on when you resolve.
  I should report it as "at install time today" and not as a fixed property.
- "Low" here means below 5.0, and quote scores 4.3. A score a bit under 5 on
  a small, stable crate is not the same as a neglected project. The next step
  is to look at these top packages one by one and see which checks pull them
  down.

## 15. Scores without the Vulnerabilities check, and a surprise about the published scores

One worry I had: Scorecard has a Vulnerabilities check. If a repository's score
already goes down because of open vulnerabilities, then "low score" and "has a
known vulnerability" are partly the same thing, and my findings could be
saying one thing twice.

**What I ran**

- Checked that I can rebuild a Scorecard score myself: the weighted mean of
  the checks that gave a result (critical 10, high 7.5, medium 5, low 2.5).
- Added `no-vulns-check` to `analyze.py`. It rebuilds every score without the
  Vulnerabilities check. Result in `results/10000pm/without-vulnerabilities-check.txt`.

**What I got**

- My rebuilt score matches the published one for 12,784 of 12,894 repositories.
  The other 110 are off by 0.1, which is rounding.
- Almost nothing changed in the results. Correlations 0.06 / 0.37 / 0.03
  against 0.05 / 0.37 / 0.03. Only the well-scored group moved a little
  (PyPI 153 roots to 146).
- The reason is the surprise. I counted which checks the published results
  contain:

| Checks in the result | Repositories |
|---|---|
| 14 | 12,407 |
| 18 | 205 |
| 11, 15 or 16 | 282 |

  The weekly published results have 14 checks. Vulnerabilities,
  Dependency-Update-Tool, CI-Tests and Contributors are missing from 96% of
  them. Only repositories that run the Scorecard action themselves have all 18.

**What I think so far**

- My worry was not needed. The scores in this study almost never include the
  Vulnerabilities check, so "low score" and "known vulnerability" are measured
  separately.
- But this is a comparability problem I had not seen. A repository scored on 18
  checks and one scored on 14 are not on the same scale. It matters now,
  because I started running Scorecard myself on the repositories with no
  published result (`cluster/score.py`), and the CLI gives all 18 checks.
- Decision before I look at any of those new scores: when I mix them in, every
  score is rebuilt from the same 14 checks, for all repositories. I will report
  both versions.
- This is also a note for the project design. "Scorecard score" from the public
  API is not one thing. A pipeline has to record which checks went into each
  score.

## 16. Everything loaded into GUAC, and a cross-check through GraphQL

The mentorship pipeline ends in GUAC, so I wanted my data in a real GUAC
instance and not only in my own files.

**What I ran**

- Syft made one SPDX SBOM per resolved package from its lock file: 29,050 SBOMs.
- `guacone collect files` loaded them into GUAC v1.1.0 on the cluster
  (`cluster/guac-ingest.yaml`). About 5 minutes per ecosystem.
- `cluster/guac_check.py` asks GUAC over GraphQL which sampled packages depend
  on a given package. I compared that with a plain count over my resolver files.

**What I got**

| Package | My files | GUAC |
|---|---|---|
| six (PyPI) | 803 | 803 |
| debug (npm) | 1,074 | 1,082 |
| quote (crates.io) | 5,942 | 5,943 |

GUAC holds the graph in memory and uses about 8 GB for the 29,050 SBOMs. One
query like the above takes about 15 seconds.

**What I think so far**

- Two separate paths (lock file to my JSON, lock file to Syft to SPDX to GUAC)
  agree exactly for PyPI and within 1% for the others. The pipeline in the
  project description works at this size.
- The small differences (8 extra npm packages, 1 crate) are the root package
  counting itself: Syft keeps the root in its SBOM, so GUAC's IsDependency
  includes it, while my files strip the root from its own dependency list.
  Checked on express: my 64 is the external-dependency count, GUAC's 65 adds
  express itself. Not a data error.
- GUAC also keeps the links between dependencies (debug has 9,086 edges, most
  of them between non-sampled packages). My files only keep the flat list per
  package. Depth questions ("how many steps away is the weak package") need
  GUAC or the lock files, so that is where it becomes useful.
- Scorecard results and OSV are not in GUAC yet. Next.

## 17. How deep are the low-scoring dependencies?

The project description asks how deep to go in the dependency tree. So I
wanted to know where the low-scoring dependencies actually sit. Did the
maintainer pick them, or did they come along with something else?

**What I ran**

- `cluster/depth.py` reads the edges from each lock file and counts the steps
  from the root to every dependency (1 = asked for directly).
- `analyze_depth.py` joins that with the scores, for the same analysed roots as
  before. Result in `results/10000pm/depth.txt`.
- npm and crates.io only. For PyPI I had told uv not to write the "via"
  comments, so the edges are not in the files. Fixed in `resolve.py`, PyPI
  comes with the next run.

**What I got**

| | npm | crates.io |
|---|---|---|
| Dependency links that are direct | 15% | 20% |
| Low-scoring links that are direct | 14% | 20% |
| Share of links that are low-scoring at step 1 | 53% | 37% |
| ... at step 3 | 61% | 41% |
| ... at step 5 or more | 61% | 31% |
| Roots with a low-scoring dependency where at least one is direct | 86% [84-87] | 78% [76-80] |
| Roots where all of them are further down | 14% [13-16] | 22% [20-24] |
| Same, well-scored roots only | 26% [19-35] | 22% [14-35] |

**What I think so far**

- I expected the weak packages to hide deep in the tree. They do not. A
  dependency is about as likely to be low-scoring at step 1 as at step 5.
- Still, 80 to 86% of the low-scoring links are not direct. The maintainer
  never chose them, and looking at `package.json` or `Cargo.toml` will not show
  them. That is simply because most of any tree is indirect.
- For most projects the problem starts at the first step: 86% of npm roots
  with a low-scoring dependency asked for at least one of them directly.
- So for the design question "how deep": direct dependencies alone would find
  most affected projects, but miss most of the weak links and miss 14 to 22%
  of the affected projects completely. For well-scored npm projects that is
  one in four.
- 230 crates.io links had no depth (0.5%). Probably renamed crates. To check.

## 18. Why the most shared weak packages score low

In entry 14 I said a score a bit under 5 on a small, stable package may not
mean a neglected project. So I looked at the checks one by one.

**What I ran**

`SNAPSHOT=10000pm python3 analyze_weak.py`. Two things per ecosystem:

- the ten low-scoring packages most roots depend on, with every check score
- over all low-scoring dependency repositories: if one check went to 10 and
  nothing else changed, how many would reach 5.0

Result in `results/10000pm/weak-packages.txt`.

**What I got**

The most shared ones look alike. six, h11, mdurl, httpcore in PyPI, debug,
function-bind, hasown, inherits in npm, cfg-if, once_cell,
num-traits in crates.io: Binary-Artifacts 10, Dangerous-Workflow 10, License
10, and then 0 for Branch-Protection, SAST, Pinned-Dependencies,
Token-Permissions, CII. Maintained is 0 to 3 for 5 of the top ten in PyPI and
for all ten in npm and in crates.io.

Share of low-scoring dependency repositories that one check alone would lift to 5.0:

| Check | PyPI (864 repos) | npm (2,916) | crates.io (1,080) |
|---|---|---|---|
| Token-Permissions | 31% | 15% | 19% |
| Code-Review | 26% | 16% | 13% |
| Pinned-Dependencies | 22% | 6% | 14% |
| SAST | 22% | 9% | 15% |
| Maintained | 17% | 13% | 14% |
| Security-Policy | 19% | 5% | 13% |

**What I think so far**

- These packages do nothing dangerous. No binaries, no risky workflows, a
  license. What they lack is process: branch protection, review, pinned
  actions, a security policy, static analysis.
- "Maintained" is the unfair one. It is 0 when there was no commit in 90 days.
  six or cfg-if are finished. They do not need commits. So part of "low" is
  Scorecard reading a finished small package as an abandoned one. I should say
  this wherever I show the numbers.
- Token-Permissions is the cheapest fix and the one that lifts the most: 31%
  of the low PyPI repositories would cross 5.0 with it alone. It is a few
  lines in the workflow files (`permissions: contents: read`). One person
  could send that as pull requests to the ten most shared packages of each
  ecosystem in a weekend.
- npm is harder to lift. No single check moves more than 16%, because npm's
  low repositories are low on more checks at once.
- This turns the concentration finding into something to do: a short list of
  packages and a short list of changes.

## 19. Scores and vulnerabilities in GUAC, and the study question asked through GraphQL

**What I ran**

- `guacone certifier osv` on the loaded graph. It asks OSV about every package
  GUAC knows and stores the answers as CertifyVuln. About 2 minutes.
- `cluster/guac_load.py` adds what the SBOMs do not carry, through GraphQL
  mutations: 19,385 source repositories, 12,894 Scorecard results with all
  their check scores, and 42,649 links from a package version to its repository.
- `cluster/guac_root.py` then answers my question for one package with three
  hops in the graph: its dependencies, their repositories, their scores.

**What I got**

| Package | My files | GUAC GraphQL |
|---|---|---|
| flask | 6 dependencies, 0 below 5.0, 1 without a score | the same |
| express | 64 dependencies, 21 below 5.0, 12 without | 65, 21 below 5.0, 13 without |
| tokio | 1 dependency, 0 below 5.0 | the same |

One query takes 15 to 25 seconds on the in-memory store.

**What I think so far**

- The whole chain in the project description now exists end to end on real
  data: lock file, Syft SBOM, GUAC, Scorecard and OSV attached, question
  answered in GraphQL. And it agrees with the plain-file analysis.
- express's one extra package in GUAC is express itself (entry 16): the root
  stays in the SBOM but is stripped from my dependency list. Confirmed.
- 15 seconds a query is fine for looking things up, too slow to run the whole
  study through GraphQL one root at a time (1,700 roots would be 8 hours). For
  the full numbers the files stay the main path and GUAC is the cross-check.
  With the Postgres backend this would probably be different, I could not run
  it on this cluster (entry 13).

## 20. The same run at 15,000 packages

I had the compute, so I ran the two finished ecosystems at 15,000 packages
each instead of 10,000, the full length of the PyPI and npm popularity lists.

**What I ran**

`SNAPSHOT=15000pm python3 analyze.py 5 one-per-repo`. Results in
`results/15000/main.txt`. (Rust and the two new ecosystems are still resolving;
this is PyPI and npm.)

**What I got**

| | PyPI 10k | PyPI 15k | npm 10k | npm 15k |
|---|---|---|---|---|
| Analysed roots | 1,699 | 2,404 | 1,623 | 2,474 |
| At least one dependency below 5.0 | 78% | 78% | 98% | 98% |
| Rank correlation root vs dependencies | 0.05 | -0.00 [-0.04 to 0.04] | 0.37 | 0.31 [0.27 to 0.35] |
| Reached by the 10 most shared weak packages | 49% | 49% | 55% | 58% |
| Root has a Scorecard result | 58% | 53% | 81% | 79% |

**What I think so far**

- Nothing moved. 40% more analysed roots, same answers, tighter intervals.
  The PyPI correlation is now flat to three decimals.
- Going further down the list keeps lowering the share of roots that have a
  Scorecard result at all (PyPI 58% to 53%). The measurable part of the
  ecosystem thins out past the first few thousand packages. So more packages
  is not simply more data: it is more data about less-scored projects.
- This is a good place to stop adding PyPI and npm packages. The list itself
  ends near here, and the numbers have stopped changing.

## 21. Finding repositories for Go and RubyGems

Adding Go and RubyGems, I found deps.dev often gives no source repository for
their packages, which would make both ecosystems look unscored. deps.dev links
a package to a repo through one metadata field, and these two ecosystems fill
it in less often than npm or crates.io.

**What I ran**

- Checked, on a sample of 120 RubyGems packages deps.dev had no repo for: how
  many declare a repository somewhere.
- Added a fallback for each ecosystem in `enrich.py`, used only when deps.dev
  has nothing:
  - Go: derive the repo from the module path for the common hosts
    (github.com/*, golang.org/x/* -> github.com/golang/*, k8s.io/* ->
    github.com/kubernetes/*, gopkg.in, grpc, protobuf).
  - RubyGems: read `source_code_uri` or `homepage_uri` from the rubygems.org
    API.
- Along the way `collect.get` got two fixes a bulk crawl needs: the cache is
  now written then renamed, so 24 parallel workers can't read a half-written
  file; and a client error (400/403/404/410/422) is treated as "no document"
  instead of killing the whole run (rubygems.org returns 400 for some odd gem
  names).

**What I got**

- Of 120 gems deps.dev had no repo for: 0 set `source_code_uri`, but 106 (88%)
  put a GitHub/GitLab/Bitbucket link in `homepage_uri`. The repos exist; they
  are in a field deps.dev does not read. `source_code_uri` was added to
  RubyGems late and is not enforced, so older gems only have the homepage.
- RubyGems repository identification went from 34% to **92%** of resolved gems
  (9,055 of 9,796).
- But Scorecard coverage only rose from 28% to 36%: of the gem repos now found,
  api.scorecard.dev has scored just 38%. 5,148 identified gem repos have no
  published score.

**What I think so far**

- Two different gaps were hiding behind one symptom. The first (no repo) is a
  metadata-convention gap in Ruby, and reading the homepage closes it. The
  second (no Scorecard for the repo) is scorecard.dev's weekly cron not covering
  small repos, and only running Scorecard myself would close it.
- This is a real cross-ecosystem finding, not just plumbing: how well you can
  even measure inherited risk depends on the ecosystem's metadata habits.
  npm is easiest (standard `repository` field), RubyGems hardest.
- For the write-up, RubyGems numbers come with the caveat that a third of its
  found repos are still unscored, so its low-dependency shares are lower bounds.

## 22. How far to push repository coverage, and why GitHub is almost all of it

The question of maximizing coverage: should I chase other forges and the
packages with no repo at all?

**What I ran**

- Host distribution of every identified repository.
- On the packages deps.dev gives no repo for: how many have a recoverable repo
  URL in their own registry metadata (PyPI JSON, crates.io).

**What I got**

| | distinct repos |
|---|---|
| github.com | 27,485 (99.1%) |
| gitlab.com | 211 (0.8%) |
| bitbucket.org | 25 (0.09%) |

Recoverable no-repo packages: PyPI 1% (deps.dev already has essentially all of
them), crates.io 20%, RubyGems 88% (fixed in entry 21).

**What I did and did not do**

- Added a crates.io `repository` fallback (`cargo_repo`), like the Ruby one.
  Recovers about a fifth of the crates that had no repo.
- Did not add a PyPI fallback: 1% recovery is not worth 1,000 extra requests,
  and PyPI repo coverage is already 91%.
- GitLab (211 repos) can be scored by Scorecard with a GitLab token; a small,
  optional add. Bitbucket (25 repos) has no Scorecard support at all, so those
  cannot be scored by the tool whatever I do.

**What I think so far**

- The forge barely matters: 99% of the repositories behind these five
  ecosystems are on GitHub. "Score GitLab and Bitbucket too" sounds like more
  coverage but is under 1% of repos, and a third of that (Bitbucket) is not
  possible.
- The real coverage gap is not which forge, nor packages with no repo. It is
  repositories that are found but that api.scorecard.dev has never scored. The
  only way to close that is to run Scorecard myself, which is limited by GitHub
  API budget, not by anything about forges.
- So "maximize coverage" comes down to one thing: run Scorecard on more of the
  found-but-unscored GitHub repositories, most-depended-on first.

## 23. Does inherited risk depend on how popular a package is?

So far every number is about the most-downloaded packages (ranks 1-10,000). The
obvious worry: the top of the list is the best-kept part of an ecosystem, so of
course its dependencies look decent. What happens further down, where nobody is
watching?

**What I ran**

- Drew more popularity bands per ecosystem from the same ranked lists: a *mid*
  band (ranks 10,001-20,000) and a *deep* band (40,001-50,000), plus the
  crates.io *long tail* already started (30,001-40,000). PyPI and npm publish no
  ranking past ~15,000, so they only get a partial mid band. (`sample_bands.py`,
  ranges recorded in `data/bands-manifest.json`.)
- Resolved each band on the cluster the same way as the head, one resolver job
  per band (`cluster/launch_bands.sh`), then enriched it with repos, Scorecard
  results and OSV, tagging every project with its global rank and its band
  (`enrich_band.py`).
- Rebuilt the site to show all the bands of one ecosystem together, coloured
  green (most downloaded) to red (deep tail), with check boxes to show or hide a
  band, and a new card comparing the headline number across bands
  (`site/merge_bands.py`).

**What I got** (PyPI, first bands in)

| band | ranks | depends on something weak | score↔deps rank corr |
|---|---|---|---|
| most downloaded | 1-10k | 77.5% (1317/1699) | 0.06 |
| mid | 10-15k | 79.9% (628/786) | -0.10 |

So the mid band is, if anything, slightly worse, and the already-absent
correlation stays absent. The early read is that inherited risk is not a
top-of-the-list artefact: less-popular projects lean on the same weak shared
packages, and their own score still says nothing about what they pull in.

**What went wrong**

- I launched too many resolver jobs on one node at once and the kernel evicted
  the crates.io tail job at ~7,000 of 10,000 (exit 137, out of memory). The
  resolver is resumable, so restarting it kept the 7,002 it already had and only
  re-did the rest. Lesson: stagger the memory-hungry jobs (Bundler especially),
  do not pile them all onto node4 together.

**Still running**: mid and deep bands for crates.io, Go and RubyGems. Numbers for
every ecosystem's full popularity gradient to follow once they land.
