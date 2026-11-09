from vantage.core.models import Asset, Severity
from vantage.core.store import Store
from vantage.knowledge import Signals, Technique
from vantage.modules.rank import RankEngine
from vantage.modules.rank.engine import structural_score


def _tech(tid, weight=1.0, always=False, **sig):
    return Technique(
        id=tid, name=tid, severity_hint=Severity.MEDIUM, weight=weight,
        signals=Signals(**sig), always_consider=always,
    )


# --- structural scoring -------------------------------------------------------

def test_structural_standard_https_low():
    s = structural_score(Asset(program="p", host="h", port=443, scheme="https"))
    assert s == 10.0  # baseline only


def test_structural_nonstandard_port_raises_score():
    plain = structural_score(Asset(program="p", host="h", port=443))
    odd = structural_score(Asset(program="p", host="h", port=8080))
    assert odd > plain  # interesting port bumps the score


def test_structural_http_and_tags():
    s = structural_score(
        Asset(program="p", host="h", port=80, scheme="http", tags=["nginx", "php"])
    )
    assert s > 10.0


def test_structural_is_capped():
    s = structural_score(
        Asset(program="p", host="h", port=9200, scheme="http",
              tags=["a", "b", "c", "d", "e", "f"])
    )
    assert s <= 40.0


# --- technique routing --------------------------------------------------------

def test_always_consider_routes_with_baseline():
    engine = RankEngine([_tech("idor", weight=3, always=True, path_any=["id"])])
    # path has no "id" -> baseline-only route still present
    r = engine.rank_asset(Asset(program="p", host="h", port=443, path="/home"))
    assert r.techniques
    assert r.techniques[0].technique_id == "idor"
    assert "baseline" in r.techniques[0].reasons


def test_signal_hit_beats_baseline():
    engine = RankEngine([_tech("idor", weight=3, always=True, path_any=["id"])])
    hit = engine.rank_asset(Asset(program="p", host="h", path="/user?id=5"))
    base = engine.rank_asset(Asset(program="p", host="h", path="/home"))
    assert hit.techniques[0].score > base.techniques[0].score


def test_non_always_technique_requires_signal():
    engine = RankEngine([_tech("sqli", weight=3, path_any=["id"])])
    none = engine.rank_asset(Asset(program="p", host="h", path="/home"))
    assert none.techniques == []  # not routed without a signal
    hit = engine.rank_asset(Asset(program="p", host="h", path="/items?id=1"))
    assert hit.techniques and hit.techniques[0].technique_id == "sqli"


def test_tech_tag_substring_match():
    engine = RankEngine([_tech("ssti", weight=3, tech_any=["flask"])])
    r = engine.rank_asset(Asset(program="p", host="h", tags=["Flask/2.0", "Python"]))
    assert r.techniques and "tech~flask" in r.techniques[0].reasons


def test_port_signal_match():
    engine = RankEngine([_tech("exposed-admin", weight=2, port_any=[8080])])
    r = engine.rank_asset(Asset(program="p", host="h", port=8080))
    assert r.techniques and "port=8080" in r.techniques[0].reasons


def test_techniques_sorted_by_score_desc():
    engine = RankEngine(
        [
            _tech("low", weight=1, always=True),
            _tech("high", weight=5, path_any=["admin"]),
        ]
    )
    r = engine.rank_asset(Asset(program="p", host="h", path="/admin"))
    assert [m.technique_id for m in r.techniques] == ["high", "low"]
    assert r.top_technique == "high"


def test_surface_score_combines_structural_and_techniques():
    engine = RankEngine([_tech("idor", weight=3, always=True, path_any=["id"])])
    r = engine.rank_asset(Asset(program="p", host="h", port=8080, path="/user?id=1"))
    assert r.surface_score > r.structural_score
    assert r.surface_score <= 100.0


# --- program ranking + persistence -------------------------------------------

def test_rank_program_sorts_and_persists():
    engine = RankEngine(
        [
            _tech("idor", weight=3, always=True, path_any=["id"]),
            _tech("exposed-admin", weight=2, port_any=[8080]),
        ]
    )
    with Store(":memory:") as store:
        store.upsert_asset(Asset(program="p", host="boring.com", port=443, scheme="https"))
        store.upsert_asset(Asset(program="p", host="admin.com", port=8080, scheme="http"))
        rankings = engine.rank_program(store, "p")
        # admin host (odd port + admin technique) should outrank boring host
        assert rankings[0].host == "admin.com"
        stored = store.rankings("p")
    assert len(stored) == 2
    assert stored[0]["host"] == "admin.com"
    assert stored[0]["techniques"]  # persisted technique routing


def test_rank_program_recompute_replaces():
    engine = RankEngine([_tech("idor", weight=3, always=True)])
    with Store(":memory:") as store:
        store.upsert_asset(Asset(program="p", host="h", port=443))
        engine.rank_program(store, "p")
        engine.rank_program(store, "p")  # recompute
        assert len(store.rankings("p")) == 1  # replaced, not duplicated


def test_rank_program_empty():
    with Store(":memory:") as store:
        assert RankEngine([_tech("idor", always=True)]).rank_program(store, "p") == []


def test_default_engine_runs_on_real_knowledge():
    # smoke: the shipped knowledge base must rank a realistic asset
    engine = RankEngine()
    r = engine.rank_asset(
        Asset(program="p", host="api.example.com", port=8080, scheme="http",
              tags=["nginx"], path="/api/v1/users?id=5")
    )
    ids = {m.technique_id for m in r.techniques}
    assert "idor" in ids
    assert r.surface_score > 0
