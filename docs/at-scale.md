# At scale (5 ecosystems)

`bear-risk scale` reads the snapshot behind the explorer. The code in
`collector/` collected it on 2026-12-06 on a cluster, and resolved every
tree with the package manager itself: uv, npm, cargo, bundler and go. For
each of PyPI, npm, crates.io, RubyGems and Go it holds the packages at
ranks 1 to 10,000 that resolved, from 8,650 for Go to 9,927 for crates.io.
Four of the rankings are by downloads. Go has no download counts, so its
ranking is by number of dependent repos.

Lower tiers follow: up to rank 15,000 or so for PyPI and npm, up to 20,000
and then 40,001 to 50,000 for the other three, and 30,001 to 40,000 for
crates.io as well. That makes 13,608 roots for PyPI and 38,480 for
crates.io. Every package is matched to Scorecard and OSV.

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

## Own score against the dependencies' scores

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

## Rebuilding the snapshot

The snapshot above was collected on a cluster by the code in `collector/`.
`bear-risk snapshot` is a second collector, written separately, that needs
no cluster and writes the same file format. For each root it takes the
newest release from deps.dev, resolves the dependency list, drops what
lives in the root's own repo, and looks up the repo link, the Scorecard and
the OSV advisories for every package version. Two collectors that agree are
worth more than one, so the rest of this page checks how far they do.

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
only count roots that pass the rule from the top of this page in both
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
  The two read cargo differently. `collector/cluster/resolve.py` takes the
  packages from Cargo.lock and uses `cargo metadata` to mark the Linux
  ones, and `cargo.py` here reads `cargo tree`. I haven't traced the
  difference to that yet.
- Some scores differ. Scorecard scanned again on 2026-12-07, between the
  two collections.
- The comparison also found a bug in my pilot, the case-sensitive Scorecard
  lookup described in [pilot.md](pilot.md).

A full rebuild is the same command without `--limit`. I haven't run one.
The sample took under an hour, but the 60 Go roots downloaded 3.9 GB of
modules and the 200 crates 2.9 GB, so the full lists are a job for a
cluster.
