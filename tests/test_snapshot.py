from bear_risk import cargo, gems, gomod, snapshot, sources


def test_gem_requirements():
    v = gems.parse_version
    assert gems.satisfies(v("3.2.9"), "~> 3.0")
    assert not gems.satisfies(v("4.0.0"), "~> 3.0")
    assert gems.satisfies(v("2.1.9"), "~> 2.1.3")
    assert not gems.satisfies(v("2.2.0"), "~> 2.1.3")
    assert gems.satisfies(v("1.0"), "= 1.0.0")
    assert gems.satisfies(v("3.0.0"), ">= 3.0.0") and not gems.satisfies(v("4.0"), "< 4")
    assert v("2.0.0.rc1") is None


def test_parse_info_skips_platform_builds():
    text = "---\n1.0.0 |checksum:aa\n1.1.0 rack:< 4&>= 3.0.0,tilt:~> 2.0|checksum:bb,ruby:>= 2.7\n1.1.0-java rack:>= 3|checksum:cc\n"
    info = gems.parse_info(text)
    assert info == {"1.0.0": [], "1.1.0": [("rack", ["< 4", ">= 3.0.0"]), ("tilt", ["~> 2.0"])]}


def fake_index(monkeypatch, index):
    monkeypatch.setattr(gems, "releases", lambda gem: index.get(gem))


def test_gem_resolve_takes_newest_that_fits(monkeypatch):
    fake_index(
        monkeypatch,
        {
            "app": {"1.0": [("web", [">= 1"]), ("bundler", [">= 1"])]},
            "web": {"1.0": [], "2.0": [("json", ["~> 2.0"])], "3.0.0.beta1": []},
            "json": {"2.4": [], "2.9": [], "3.0": []},
        },
    )
    assert gems.resolve("app", "1.0") == [("json", "2.9"), ("web", "2.0")]


def test_gem_resolve_repicks_when_a_later_requirement_disagrees(monkeypatch):
    fake_index(
        monkeypatch,
        {
            "app": {"1.0": [("a", [">= 1"]), ("b", [">= 1"])]},
            "a": {"1.0": [("shared", [">= 1"])]},
            "b": {"1.0": [("shared", ["< 2"])]},
            "shared": {"1.5": [], "2.0": [("extra", [">= 1"])]},
            "extra": {"1.0": []},
        },
    )
    # shared 2.0 is picked first, then b's "< 2" pushes it back and extra drops out
    assert gems.resolve("app", "1.0") == [("a", "1.0"), ("b", "1.0"), ("shared", "1.5")]


def test_gem_resolve_gives_up_on_a_conflict(monkeypatch):
    fake_index(monkeypatch, {"app": {"1.0": [("a", ["> 5"])]}, "a": {"1.0": []}})
    assert gems.resolve("app", "1.0") is None
    assert gems.resolve("app", "9.9") is None


def test_go_list_output():
    out = "github.com/a/root v1.0.0\n\ngolang.org/x/sys v0.41.0\ngolang.org/x/sys v0.41.0\nprobe \ngithub.com/b/c v2.0.0+incompatible\n"
    assert gomod.parse_list(out, "github.com/a/root") == [
        ("github.com/b/c", "v2.0.0+incompatible"),
        ("golang.org/x/sys", "v0.41.0"),
    ]


def test_cargo_tree_output():
    out = (
        "probe v0.0.0 (/tmp/x)\n"
        "clap v4.6.10\n"
        "anstream v1.0.1\n"
        "syn v2.0.119 (proc-macro)\n"
        "anstream v1.0.1 (*)\n"
        "[build-dependencies]\n"
        "autocfg v1.5.1\n"
    )
    assert cargo.parse_tree(out, "clap") == [("anstream", "1.0.1"), ("autocfg", "1.5.1"), ("syn", "2.0.119")]


def test_go_resolve_reads_its_cache(tmp_path, monkeypatch):
    import hashlib
    import json

    monkeypatch.setattr(gomod, "CACHE", tmp_path)
    key = hashlib.sha256(b"example.com/m@v1.0.0").hexdigest()
    (tmp_path / f"{key}.json").write_text(json.dumps([["golang.org/x/sys", "v0.41.0"]]))
    assert gomod.resolve("example.com/m", "v1.0.0") == [("golang.org/x/sys", "v0.41.0")]


def test_bands_and_spread():
    assert [snapshot.band(r) for r in (1, 10_000, 10_001, 35_000, 40_001)] == ["top", "top", "mid", "tail", "deep"]
    assert snapshot.spread(list(range(100)), 4) == [0, 25, 50, 75]
    assert snapshot.spread([1, 2, 3], None) == [1, 2, 3]
    assert snapshot.spread([1, 2, 3], 10) == [1, 2, 3]


def test_check_string_and_osv_version():
    text = snapshot.check_string({"Maintained": 10, "Code-Review": 3, "Branch-Protection": -1})
    assert text == "t3-" + "-" * 15
    assert snapshot.osv_version("go", "v2.0.0+incompatible") == "2.0.0"
    assert snapshot.osv_version("npm", "1.2.3") == "1.2.3"


def test_build_drops_dependencies_from_the_roots_own_repo(monkeypatch):
    trees = {"root": ("2.0", [("sibling", "2.0"), ("other", "1.0"), ("nolink", "0.1")])}
    repos = {
        ("root", "2.0"): "github.com/o/mono",
        ("sibling", "2.0"): "github.com/o/mono",
        ("other", "1.0"): "github.com/x/other",
        ("nolink", "0.1"): None,
    }
    cards = {"github.com/o/mono": sources.Scorecard("github.com/o/mono", "2026-12-01", 7.5, {"Maintained": 10})}
    monkeypatch.setattr(snapshot, "resolve", lambda eco, name: trees.get(name))
    monkeypatch.setattr(sources, "repo_links", lambda eco, versions: repos)
    monkeypatch.setattr(sources, "scorecard", lambda repo: cards.get(repo))
    monkeypatch.setattr(snapshot, "osv_counts", lambda eco, versions: {("other", "1.0"): 2})

    data = snapshot.build("pypi", [("root", 12_000), ("gone", 3)])
    assert (data["sampled"], data["resolved"]) == (2, 1)
    rows = {p[0]: p for p in data["packages"]}
    assert rows["root"] == ["root", "2.0", 7.5, 0, "o/mono", "t" + "-" * 17]
    assert rows["other"] == ["other", "1.0", None, 2, "x/other", ""]
    assert rows["nolink"][4] == ""
    index, rank, deps, band = data["roots"][0]
    assert (data["packages"][index][0], rank, band) == ("root", 12_000, "mid")
    assert sorted(data["packages"][i][0] for i in deps) == ["nolink", "other"]
