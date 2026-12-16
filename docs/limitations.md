# Limitations

- The pilot is 20 roots, all near the top of the download charts. The
  bigger snapshot shows it understates inherited risk.
- The PyPI roots were picked on a day when deps.dev had no graph for a third
  of the candidates, so the most downloaded packages are missing from the
  sample. Picking again changes 5 of the 20 roots.
- deps.dev stopped computing new graphs on 2026-12-14. The pilot runs on
  its pinned roots until 2027-05-20. Picking new roots, or rebuilding npm
  and PyPI trees, needs a resolver of its own after that.
- The raw data behind the pinned 5-ecosystem snapshot, about 45 MB, is not
  in git. The code that collected it is in `collector/`, and the files built
  from it are pinned by hash in `inputs/depstudy-snapshot.json`.
  `bear-risk snapshot`, the second collector, has only been run on a sample.
- Go is ranked by dependent repos and the other four by downloads, so the
  Go column is not the same kind of sample.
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
