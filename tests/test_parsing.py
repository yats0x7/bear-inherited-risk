import pandas as pd

from bear_risk import analyze, lockfile, sources, vulnstats


def test_depth_is_shortest_path():
    # 0 -> 1 -> 2, and 0 -> 2 directly: node 2 should be depth 1
    graph = {
        "nodes": [
            {"versionKey": {"name": "root", "version": "1"}, "relation": "SELF"},
            {"versionKey": {"name": "a", "version": "1"}, "relation": "DIRECT"},
            {"versionKey": {"name": "b", "version": "1"}, "relation": "DIRECT"},
            {"versionKey": {"name": "c", "version": "1"}, "relation": "INDIRECT"},
        ],
        "edges": [
            {"fromNode": 0, "toNode": 1},
            {"fromNode": 1, "toNode": 2},
            {"fromNode": 0, "toNode": 2},
            {"fromNode": 2, "toNode": 3},
        ],
    }
    depth = {n.name: n.depth for n in sources.nodes_with_depth(graph)}
    assert depth == {"root": 0, "a": 1, "b": 1, "c": 2}


def test_prerelease_pattern():
    for v in ["3.0.0.dev0", "1.0.0-beta.1", "2.0rc1", "1.0a2"]:
        assert sources.PRERELEASE.search(v), v
    for v in ["2.63.3", "1.22.14", "2026.9.0"]:
        assert not sources.PRERELEASE.search(v), v


def test_purl():
    assert sources.purl("npm", "@babel/core", "7.0.0") == "pkg:npm/%40babel/core@7.0.0"
    assert sources.purl("npm", "qs", "6.5.2") == "pkg:npm/qs@6.5.2"
    assert sources.purl("pypi", "PyYAML", "6.0") == "pkg:pypi/pyyaml@6.0"


def test_source_repo_prefers_attested_link(monkeypatch):
    data = {
        "relatedProjects": [
            {"projectKey": {"id": "github.com/sponsors/someone"}, "relationType": "SOURCE_REPO", "relationProvenance": "UNVERIFIED_METADATA"},
            {"projectKey": {"id": "github.com/Old/Name"}, "relationType": "SOURCE_REPO", "relationProvenance": "UNVERIFIED_METADATA"},
            {"projectKey": {"id": "github.com/pypa/hatch"}, "relationType": "SOURCE_REPO", "relationProvenance": "PYPI_PUBLISH_ATTESTATION"},
        ]
    }
    monkeypatch.setattr(sources, "fetch_json", lambda url: data)
    assert sources.source_repo("pypi", "hatchling", "1") == ("github.com/pypa/hatch", "PYPI_PUBLISH_ATTESTATION")


def test_npm_lookup_walks_up_node_modules():
    lock = {
        "packages": {
            "": {"dependencies": {"top": "1"}},
            "node_modules/top": {"version": "1.0.0", "dependencies": {"shared": "^2", "nested": "1"}},
            "node_modules/shared": {"version": "2.0.0"},
            "node_modules/top/node_modules/nested": {"version": "1.0.0", "dependencies": {"shared": "^2"}},
            "node_modules/unrelated": {"version": "9.9.9"},
        }
    }
    got = sorted(lockfile.npm_nodes(lock, "top"))
    assert got == [("nested", "1.0.0", 1), ("shared", "2.0.0", 1)]


def test_uv_output_parsing():
    text = """\
certifi==2024.8.30
    # via requests
idna==3.10
    # via
    #   anyio
    #   requests
anyio==4.0.0
    # via httpx
httpx==0.27.0
    # via -r req.in
requests==2.32.3
    # via httpx
"""
    got = sorted(lockfile.uv_nodes(text, "httpx"))
    assert got == [("anyio", "4.0.0", 1), ("certifi", "2024.8.30", 2), ("idna", "3.10", 2), ("requests", "2.32.3", 1)]


def test_aliases_collapse_to_one_flaw():
    vulns = pd.DataFrame(
        {
            "id": ["GHSA-1", "PYSEC-1", "GHSA-2"],
            "aliases": ["['CVE-1', 'PYSEC-1']", "['CVE-1']", "[]"],
            "withdrawn": [False, False, False],
            "severity": ["HIGH", "", "LOW"],
        }
    )
    canon = vulnstats.canonical_ids(vulns)
    assert canon["GHSA-1"] == canon["PYSEC-1"] != canon["GHSA-2"]

    members = pd.DataFrame({"system": ["pypi"], "root": ["r"], "purl": ["p"], "depth": [1]})
    hits = pd.DataFrame({"purl": ["p", "p", "p"], "vuln_id": ["GHSA-1", "PYSEC-1", "GHSA-2"]})
    table = vulnstats.depth_table(members, hits, vulns, "x")
    assert table["distinct_flaws"].sum() == 2
    sev = vulnstats.severity_table(members, hits, vulns)
    assert sev.loc["pypi", "HIGH"] == 1 and sev.loc["pypi", "LOW"] == 1


def test_coverage_status_order():
    assert analyze.coverage_status(None, None, None) == "no repo link"
    assert analyze.coverage_status("github.com/a/b", float("nan"), None) == "no scorecard"
    assert analyze.coverage_status("github.com/a/b", 7.0, 30) == "stale scorecard"
    assert analyze.coverage_status("github.com/a/b", 7.0, 3) == "fresh scorecard"


def test_pinned_roots_keep_their_saved_version(tmp_path, monkeypatch):
    from bear_risk import roots, sources

    pins = tmp_path / "pilot-roots.csv"
    pins.write_text("system,name,version,rank\nnpm,a,1.0.0,7\npypi,b,2.0.0,3\n")
    monkeypatch.setattr(roots, "PINNED", pins)
    asked = []

    def graph(system, name, version):
        asked.append((name, version))
        return [sources.Node(name, version, 0, "SELF")] + [sources.Node(f"d{i}", "1", 1, "DIRECT") for i in range(3)], ""

    monkeypatch.setattr(sources, "dependency_graph", graph)
    monkeypatch.setattr(sources, "source_repo", lambda *a: ("github.com/x/a", "SLSA_ATTESTATION"))
    monkeypatch.setattr(sources, "default_version", lambda *a: "9.9.9")

    picked = roots.pinned_roots("npm")
    assert [(r.name, r.version, r.rank, r.n_direct) for r in picked] == [("a", "1.0.0", 7, 3)]
    assert asked == [("a", "1.0.0")]


def test_scorecard_retries_under_the_spelling_deps_dev_has(monkeypatch):
    from bear_risk.http import NotFound

    api = {f"{sources.SCORECARD}/github.com/Owner/Repo": {"date": "2026-12-01", "score": 6.1, "checks": None}}
    project = {"scorecard": {"date": "2026-08-24", "overallScore": 4.0, "repository": {"name": "github.com/Owner/Repo"}}}

    def fetch(url, *args, **kwargs):
        if url in api:
            return api[url]
        if url.startswith(sources.DEPSDEV + "/projects/"):
            return project
        raise NotFound(url)

    monkeypatch.setattr(sources, "fetch_json", fetch)
    card = sources.scorecard("github.com/owner/repo")
    assert (card.date, card.score, card.checks) == ("2026-12-01", 6.1, {})

    # nothing in the API under either spelling: fall back to deps.dev's copy
    api.clear()
    card = sources.scorecard("github.com/owner/repo")
    assert (card.date, card.score) == ("2026-08-24", 4.0)


def test_lockfile_summary_counts_roots_and_late_flaws():
    members = pd.DataFrame(
        [("pypi", "a", "p1", 1), ("pypi", "a", "p2", 2), ("pypi", "b", "p3", 1), ("npm", "c", "p4", 1)],
        columns=["system", "root", "purl", "depth"],
    )
    hits = pd.DataFrame([("p1", "GHSA-1"), ("p2", "PYSEC-1"), ("p2", "GHSA-2")], columns=["purl", "vuln_id"])
    vulns = pd.DataFrame(
        [
            ("GHSA-1", "['PYSEC-1']", False, "HIGH", "2026-03-01T00:00:00Z"),
            ("PYSEC-1", "['GHSA-1']", False, "HIGH", "2026-03-02T00:00:00Z"),
            ("GHSA-2", "[]", False, "LOW", "2025-01-01T00:00:00Z"),
        ],
        columns=["id", "aliases", "withdrawn", "severity", "published"],
    )
    then = pd.DataFrame(
        [("pypi", "a", "2025-12-05"), ("pypi", "b", "2025-12-05"), ("npm", "c", "2025-12-05"), ("npm", "d", "2025-12-05")],
        columns=["system", "root", "cutoff"],
    )
    table = vulnstats.lockfile_summary(members, hits, vulns, then)
    assert table.loc["pypi"].tolist() == [2, 2, 1, 2, 1]
    assert table.loc["npm"].tolist() == [2, 1, 0, 0, 0]
    assert table.loc["all"].tolist() == [4, 3, 1, 2, 1]
