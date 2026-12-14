import pytest

from bear_risk import scale


def pkg(name, score, repo, checks="t" * 18, vulns=0):
    return [name, "1.0", score, vulns, repo, checks if score is not None else ""]


def eco(roots, packages):
    return {"packages": packages, "roots": roots}


def five_deps(start=1):
    return [pkg(f"d{i}", 8, f"o/d{i}") for i in range(start, start + 5)]


def test_check_value():
    assert [scale.check_value(c) for c in "0 9 t -".split()] == [0, 9, 10, None]


def test_wilson_matches_the_explorer():
    # PyPI top band on the site: 1317 of 1699, interval 0.7547 to 0.7944
    lo, hi = scale.wilson(1317, 1699)
    assert lo == pytest.approx(0.7547, abs=1e-4)
    assert hi == pytest.approx(0.7944, abs=1e-4)
    assert scale.wilson(0, 0) == (0.0, 0.0)


def test_root_needs_a_scorecard_and_five_outside_deps():
    packages = [pkg("scored", 7, "o/a"), pkg("unscored", None, "o/b"), pkg("few", 7, "o/c")] + five_deps(3)
    roots = [
        [0, 1, [3, 4, 5, 6, 7], "top"],
        [1, 2, [3, 4, 5, 6, 7], "top"],
        [2, 3, [3, 4, 5, 6], "top"],
    ]
    kept = scale.analysed_roots(eco(roots, packages))
    assert [r[scale.NAME] for r, _ in kept] == ["scored"]


def test_deps_in_the_roots_own_repo_do_not_count():
    # 4 outside deps plus a monorepo sibling is still only 4
    packages = [pkg("root", 7, "o/mono"), pkg("sibling", 7, "o/mono")] + five_deps(2)
    assert scale.analysed_roots(eco([[0, 1, [1, 2, 3, 4, 5], "top"]], packages)) == []
    kept = scale.analysed_roots(eco([[0, 1, [1, 2, 3, 4, 5, 6], "top"]], packages))
    assert [d[scale.NAME] for d in kept[0][1]] == ["d2", "d3", "d4", "d5", "d6"]


def test_one_root_per_repo_most_downloaded_wins():
    packages = [pkg("less-popular", 7, "o/same"), pkg("popular", 7, "o/same")] + five_deps(2)
    roots = [[0, 50, [2, 3, 4, 5, 6], "top"], [1, 3, [2, 3, 4, 5, 6], "top"]]
    kept = scale.analysed_roots(eco(roots, packages))
    assert [r[scale.NAME] for r, _ in kept] == ["popular"]


def test_band_filter():
    packages = [pkg("a", 7, "o/a"), pkg("b", 7, "o/b")] + five_deps(2)
    roots = [[0, 1, [2, 3, 4, 5, 6], "top"], [1, 9000, [2, 3, 4, 5, 6], "deep"]]
    assert len(scale.analysed_roots(eco(roots, packages))) == 2
    assert [r[scale.NAME] for r, _ in scale.analysed_roots(eco(roots, packages), "deep")] == ["b"]


def test_low_share_ignores_unscored_deps():
    deps = [pkg("a", 3, "o/a"), pkg("b", 8, "o/b"), pkg("c", None, "o/c")]
    assert scale.low_share(deps) == 0.5
    assert scale.low_share([pkg("c", None, "o/c")]) is None


def test_thresholds_split_overall_key_and_any():
    checks = list(scale.KEY_CHECKS) + ["Fuzzing"]
    packages = [pkg("root", 9, "o/root")] + [
        pkg("fine", 9, "o/fine", "tttt9"),
        pkg("fuzzless", 8, "o/fuzzless", "tttt0"),  # only a non-key check fails
        pkg("unreviewed", 6, "o/unreviewed", "t2ttt"),  # a key check fails
        pkg("weak", 3, "o/weak", "0000-"),
        pkg("noscore", None, "o/noscore"),
    ]
    table = scale.thresholds({"x": eco([[0, 1, [1, 2, 3, 4, 5], "top"]], packages)}, checks)
    row = table[table["cut-off"] == 5].iloc[0]
    assert row["scored dependency repos"] == 4
    assert row["overall score below"] == 0.25
    assert row["any of the 4 key checks below"] == 0.5
    assert row["any check at all below"] == 0.75


def test_rank_correlation_only_looks_at_order():
    assert scale.rank_correlation([(1, 10), (2, 11), (3, 500)]) == pytest.approx(1.0)
    assert scale.rank_correlation([(1, 9), (2, 4), (3, 1)]) == pytest.approx(-1.0)


def test_shared_low_repos_most_roots_first():
    weak, weaker, fine = pkg("weak", 3, "o/weak"), pkg("weaker", 2, "o/weaker"), pkg("fine", 8, "o/fine")
    nameless = pkg("nameless", 1, "")
    roots = [(pkg("a", 7, "o/a"), [weak, weaker, fine]), (pkg("b", 7, "o/b"), [weak, fine, nameless])]
    assert scale.shared_low_repos(roots) == ["o/weak", "o/weaker"]


def test_score_pairs_can_leave_repos_out():
    deps = [pkg("weak", 2, "o/weak"), pkg("x", 4, "o/x"), pkg("y", 9, "o/y"), pkg("unscored", None, "o/z")]
    roots = [(pkg("root", 7, "o/root"), deps)]
    assert scale.score_pairs(roots) == [(7, 4)]
    assert scale.score_pairs(roots, without=frozenset({"o/weak"})) == [(7, 6.5)]
    assert scale.score_pairs(roots, without=frozenset({"o/weak", "o/x", "o/y"})) == []


def test_score_pairs_other_orgs_only():
    deps = [pkg("sibling", 9, "Acme/tools"), pkg("x", 3, "other/x")]
    assert scale.score_pairs([(pkg("root", 7, "acme/app"), deps)], other_orgs_only=True) == [(7, 3)]


def test_good_root_low_deps_counts_only_roots_at_five_or_more():
    assert scale.good_root_low_deps([(4, 2), (5, 4.9), (8, 5), (9, 3)]) == (2, 3)


def test_own_vs_inherited_on_a_tiny_ecosystem():
    weak = pkg("weak", 2, "o/weak")
    packages = [pkg("good", 8, "acme/good"), pkg("poor", 3, "o/poor"), weak] + five_deps(3) + [pkg("d8", 1, "o/d8")]
    roots = [
        [0, 1, [2, 3, 4, 5, 6, 7], "top"],  # five deps at 8 and the weak one
        [1, 2, [2, 8, 3, 4, 5], "top"],  # everything it uses is in its own org
    ]
    row = scale.own_vs_inherited({"toy": eco(roots, packages)}).iloc[0]
    assert row["roots"] == 2
    assert row["roots scoring 5+"] == 1
    assert row["of those, median dependency below 5"] == 0
    assert row["roots under one of those 10"] == 1
    assert row["dependencies in the root's own org"] == pytest.approx(0.455, abs=1e-3)
