# collector

The code that collected the 5-ecosystem snapshot, and the page that shows
it at https://depstudy.airis.org.in/. It ran on one 24-core node of our
college cluster. Plain Python 3.9+, nothing to install.

`LOG.md` is the research log. It has 23 entries, from the first three
packages to the popularity bands. Each one says what I ran, what came out
and what I think it means. When a later entry proves an earlier one wrong
it says so, and the old entry stays as it was. Read that first.

## The steps

| step | files | what happens |
|---|---|---|
| pick packages | `sample.py`, `sample_bands.py` | Take the top of each ecosystem's ranking, then lower rank ranges. |
| resolve | `cluster/resolve.py` | Ask the package manager itself for the dependency list. No package code runs. |
| SBOMs and GUAC | `cluster/sbom.py`, `cluster/guac*` | Syft makes an SBOM from every lockfile. GUAC loads them and answers the same question over GraphQL. |
| join | `enrich.py`, `enrich_band.py` | Find each package's repo, its Scorecard result and its OSV advisories. |
| count | `analyze.py`, `analyze_depth.py`, `analyze_weak.py` | Print the numbers in `results/`. |
| page | `site/` | Build the data files and the explorer page. |

The rankings are not the same kind of thing everywhere:

| ecosystem | ranking |
|---|---|
| PyPI | hugovk/top-pypi-packages, downloads over 30 days |
| npm | npm-high-impact, top downloads |
| crates.io | the crates.io API sorted by downloads |
| RubyGems | packages.ecosyste.ms sorted by downloads |
| Go | packages.ecosyste.ms sorted by number of dependent repos |

The Go proxy publishes no download counts, so Go is ranked by how many
repos depend on a module. Keep that in mind when comparing it with the
other four.

How each ecosystem is resolved:

| ecosystem | command |
|---|---|
| PyPI | `uv pip compile --no-build` |
| npm | `npm install --package-lock-only --ignore-scripts --omit=dev` |
| crates.io | `cargo generate-lockfile`, then `cargo metadata` |
| RubyGems | `bundle lock` |
| Go | `go get`, then `go list -deps` |

`collect.py` is the earlier path. It takes the dependency graph from
deps.dev, and the 2,000 and the first 10,000 runs used it. Entry 11 of the
log is where it stops being trusted for Rust. `cluster/score.py` runs
Scorecard on repos that have no published result. `exploration/` has the
first two scripts from when I was learning the tools.

## Running it

Without a cluster, the deps.dev path works on a laptop:

```sh
python3 sample.py 2000
python3 collect.py 2000
python3 analyze.py
```

deps.dev stopped computing graphs for new releases on 2026-12-14, so this
path gets worse over time. `docs/pilot.md` says more.

The cluster scripts expect k3s, a namespace called `depstudy`, and ssh to
the control node:

```sh
export DEPSTUDY_HOST=my-control-node
cluster/run.sh 10000
```

The job files pin pods to a node called `node4`. Change that to one of
yours.

## Check your own project

`check.py` reads a lock file and gives the Scorecard status of everything
in it.

```sh
python3 check.py path/to/package-lock.json
python3 check.py path/to/Cargo.lock
python3 check.py path/to/requirements.txt
```

It prints how many dependencies score below 5, which have no score, which
have a known vulnerability, and the weak checks of the lowest ones. Then it
says where that puts the project against the snapshot
(`data/baseline.json`). Nothing is installed and no package code runs.

## What is not here

- `data/`, about 45 MB of samples, resolved lists and snapshots. The files
  the page serves are built from it, and `bear-risk scale` in the main
  package downloads those and checks them against the hashes in
  `inputs/depstudy-snapshot.json`.
- `results/10000pm/weak-packages.txt`. It is a list of low-scoring packages
  by name with every check score. `analyze_weak.py` writes it. The log names
  some of them where an entry needs to, and entry 18 explains why most of
  them score low without being neglected.
