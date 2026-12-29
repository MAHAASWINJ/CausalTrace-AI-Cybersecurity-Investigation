"""Tests for the CausalTrace reconstruction engine (graph, reliability, hypotheses,
causal grading, counterfactuals). Ground truth is read only by the assertions."""
from __future__ import annotations

import dataclasses
from datetime import UTC, datetime, timedelta

import pytest

from app.engine import counterfactual as cf
from app.engine.causal import AssociationModel, grade_link, mechanistic_link
from app.engine.entities import extract_entities, normalize_device, normalize_ip, normalize_process, normalize_user
from app.engine.graph import GraphConfig, expand_related, pair_score
from app.engine.hypotheses import EXPERT_BETA, HypothesisConfig, learned_weights
from app.engine.pipeline import reconstruct
from app.engine.profiles import build_profile
from app.engine.reliability import compute_reliability, detect_conflicts
from app.engine.types import Evidence
from app.research.harness import load_scenario, train_detector

T0 = datetime(2026, 11, 3, 10, 0, tzinfo=UTC)


def ev(i, minutes, etype, **kw) -> Evidence:
    return Evidence(id=i, timestamp=T0 + timedelta(minutes=minutes), event_type=etype, **kw)


@pytest.fixture(scope="module")
def detector():
    return train_detector(seed=1000)


def _investigate(scenario: str, seed: int, detector, n_seeds: int = 10):
    L = load_scenario(scenario, seed, detector)
    seeds = sorted(L.evidence, key=lambda e: -(e.anomaly_score or 0))[:n_seeds]
    prof = build_profile(L.evidence)
    rel = compute_reliability(L.evidence, context=L.evidence, profile=prof)
    added = expand_related(seeds, L.evidence, rel)
    items = seeds + [e for e in L.evidence if e.id in added]
    return L, items, reconstruct(items, L.evidence)


def test_evidence_has_no_ground_truth_fields():
    names = {f.name for f in dataclasses.fields(Evidence)}
    assert not any(n.startswith("gt_") or n in {"label", "incident", "stage"} for n in names)


def test_entity_normalisation():
    assert normalize_user("CORP\\Alice") == ("alice", 0.9, "strip_domain_prefix")
    assert normalize_user("Alice@Corp.Example")[0] == "alice"
    assert normalize_ip("::ffff:10.1.2.3")[0] == "10.1.2.3"
    assert normalize_ip("not-an-ip") is None
    assert normalize_device("WS-01.corp.local")[0] == "ws-01"
    assert normalize_process(r"C:\Windows\System32\cmd.exe /c whoami")[0] == "cmd.exe"
    assert normalize_process("powershell.exe -enc AAAA")[0] == "powershell.exe"
    ents = extract_entities(user="bob", src_ip="203.0.113.5", device="h1", session_id="S1")
    assert {e.key for e in ents} == {"user:bob", "ip:203.0.113.5", "device:h1", "session:S1"}


def test_pair_score_components_and_reliability_weighting():
    a = ev(1, 0, "login_failure", user="u", src_ip="203.0.113.9", anomaly_score=0.9)
    b = ev(2, 1, "login_success", user="u", src_ip="203.0.113.9", anomaly_score=0.8)
    far = ev(3, 300, "login_success", user="u", src_ip="203.0.113.9", anomaly_score=0.8)
    cfg = GraphConfig()
    near = pair_score(a, b, 1.0, 1.0, cfg)
    later = pair_score(a, far, 1.0, 1.0, cfg)
    weak = pair_score(a, b, 1.0, 0.3, cfg)
    assert near.components["progression_prior"] == 1.0
    assert near.score > later.score
    assert weak.confidence == pytest.approx(near.score * 0.3, abs=1e-3)
    assert pair_score(a, ev(4, 1, "login_success", user="other"), 1, 1, cfg) is None  # no shared entity


def test_mechanistic_vs_temporal_links():
    login = ev(1, 0, "login_success", user="u", device="h", session_id="S")
    proc = ev(2, 1, "process_start", user="u", device="h", session_id="S", process="powershell.exe -enc x",
              parent_process="cmd.exe")
    conn = ev(3, 2, "network_connection", device="h", process="powershell.exe", dst_ip="203.0.113.1")
    assert "same session" in mechanistic_link(login, proc)
    assert "attributed to process" in mechanistic_link(proc, conn)
    level, why, _ = grade_link(login, ev(4, 5, "file_access", user="u", device="h"), None)
    assert level == "temporal_only" and "no causal inference" in why


def test_association_model_adjusts_for_activity():
    hist = []
    i = 0
    for u in range(12):
        for d in range(3):
            base = d * 1440 + u
            hist += [ev(i := i + 1, base, "login_failure", user=f"u{u}"), ev(i := i + 1, base + 1, "login_success", user=f"u{u}")]
            hist += [ev(i := i + 1, base + 70 + 5 * k, "file_access", user=f"u{u}") for k in range(4)]
    m = AssociationModel(hist, window=3600)
    assoc = m.association("login_failure", "login_success")
    assert assoc.supported and assoc.ci_low > 1 and assoc.entities == 12 and assoc.rr_backward < assoc.rr_mh
    assert not m.association("file_access", "login_failure").supported


def test_association_is_not_fooled_by_busy_users_or_single_entities():
    # Two admins do both things all day, eight other users do neither. Across users the two types go together;
    # within each admin, A is not followed by B more often than anything else is.
    hist, i = [], 0
    for u in range(10):
        kinds = ["process_start", "file_access", "config_change"] if u < 2 else ["file_access"]
        for d in range(5):
            for k in range(12):
                hist.append(ev(i := i + 1, d * 1440 + 20 * k + u, kinds[k % len(kinds)], user=f"u{u}"))
    r = AssociationModel(hist).association("process_start", "config_change")
    assert r.rr_crude > 2 and not r.supported
    # A perfect pattern in one account only is an anecdote, not an association
    one = [e for e in hist if e.user == "u0"]
    assert AssociationModel(one).association("process_start", "config_change").ci_low is None


def test_learned_weights_keep_the_meaning_of_every_term():
    w = learned_weights()
    assert set(w["beta"]) == set(EXPERT_BETA) and all(v >= 0 for k, v in w["beta"].items() if k != "intercept")
    assert all(slope > 0 for slope, _ in w["calibration"].values())
    config = HypothesisConfig()
    assert config.probability("malicious", 0.0) == pytest.approx(0.5, abs=0.01)
    assert config.probability("malicious", 2.0) > config.probability("malicious", 1.0)


def test_own_weights_switch_the_learned_ones_off():
    assert HypothesisConfig.from_dict({"beta": {"coverage": 9.0}}).beta["support"] == EXPERT_BETA["support"]


@pytest.mark.parametrize(("scenario", "template"), [("ransomware", "ransomware"), ("stolen_credentials", "stolen_credentials"),
                                                    ("persistence", "account_persistence"), ("insider", "insider_data_theft")])
def test_new_templates_explain_their_scenarios(detector, scenario, template):
    _, _, rec = _investigate(scenario, 7, detector)
    assert template in [h.template_key for h in rec.hypotheses[:2]]


def test_unexplained_activity_is_reported():
    items = [ev(i, i, "config_change", user="u", device="h", anomaly_score=0.95, is_anomaly=True) for i in range(1, 6)]
    rec = reconstruct(items, items)
    explained = {i for h in rec.hypotheses if h.confidence >= 0.5 for i in h.supporting}
    assert rec.unexplained["n_suspicious"] == 5
    assert rec.unexplained["n_unexplained"] == len({e.id for e in items} - explained)


def test_conflict_detection_rules():
    fw = ev(1, 0, "network_connection", source="network", src_ip="10.0.5.10", dst_ip="203.0.113.80", dst_port=4444,
            outcome="blocked")
    edr = ev(2, 0.5, "network_connection", source="endpoint", src_ip="10.0.5.10", dst_ip="203.0.113.80", dst_port=4444,
             outcome="established", bytes_out=5_000_000)
    logon = ev(3, 10, "login_success", source="auth", user="u", session_id="S1")
    early = ev(4, 1, "process_start", source="endpoint", user="u", session_id="S1", device="h")
    other_user = ev(5, 11, "file_access", source="endpoint", user="v", session_id="S1", device="h")
    c = detect_conflicts([fw, edr, logon, early, other_user], profile=None)
    assert {x["type"] for x in c[1]} == {"outcome_conflict"}
    assert any(x["type"] == "ordering_conflict" and x["blamed"] for x in c[4])
    assert any(x["type"] == "identity_conflict" for x in c[5])
    rel = compute_reliability([fw, edr, logon, early, other_user])
    assert rel[4].components["timestamp"] < rel[3].components["timestamp"]
    assert rel[4].overall < rel[3].overall


def test_duplicates_have_zero_independent_weight():
    a = ev(1, 0, "login_failure", user="u", src_ip="1.2.3.4")
    d = dataclasses.replace(a, id=2, is_duplicate=True, duplicate_of=1)
    rel = compute_reliability([a, d])
    assert rel[2].components["duplicate_factor"] == 0.0 and rel[1].components["duplicate_factor"] == 1.0
    assert any("duplicate of event 1" in t for t in rel[2].transformations)


def test_graph_structure_and_provenance(detector):
    L, items, rec = _investigate("multi_stage", 7, detector)
    G = rec.graph
    assert all(G.has_node(f"event:{e.id}") for e in items)
    types = {d["node_type"] for _, d in G.nodes(data=True)}
    assert {"event", "user", "ip", "device", "process"} <= types
    rels = {r.relation_type for r in rec.relationships}
    assert {"authenticated_from", "performed_by", "correlated_with", "connected_to", "executed_on"} <= rels
    ids = {e.id for e in items}
    for r in rec.relationships:  # every relationship is traceable to recorded events
        assert r.supporting_event_ids and set(r.supporting_event_ids) <= ids
        assert r.explanation
    levels = {r.causal_level for r in rec.relationships if r.relation_type == "correlated_with"}
    assert "mechanistic" in levels and "temporal_only" in levels


@pytest.mark.parametrize("scenario,expected", [
    ("suspicious_auth", "credential_compromise"),
    ("multi_stage", "multi_stage_intrusion"),
    ("incomplete", "multi_stage_intrusion"),
    ("contradictory", "multi_stage_intrusion"),
])
def test_top_hypothesis_on_development_seed(detector, scenario, expected):
    _, _, rec = _investigate(scenario, 7, detector)
    assert rec.hypotheses[0].template_key == expected
    assert not rec.hypotheses[0].is_benign


def test_normal_activity_prefers_benign_explanations(detector):
    _, _, rec = _investigate("normal", 7, detector)
    assert rec.hypotheses[0].is_benign
    assert all(h.confidence < 0.5 for h in rec.hypotheses if not h.is_benign)


def test_hypothesis_evidence_is_supported_and_scored(detector):
    L, items, rec = _investigate("multi_stage", 7, detector)
    h = rec.hypotheses[0]
    assert 0 <= h.ci_low <= h.confidence + 1e-9 and h.confidence <= h.ci_high + 1e-9
    assert set(h.supporting) <= {e.id for e in items}
    assert h.causal_assessment["links"] and "No causal claim" in h.causal_assessment["statement"]
    assert any("Score: logit" in r for r in h.reasoning)
    precision = sum(L.labels[i] for i in h.supporting) / len(h.supporting)
    assert precision > 0.9


def test_contradictory_evidence_is_detected(detector):
    L, items, rec = _investigate("contradictory", 7, detector)
    conflicts = {c["type"] for r in rec.reliability.values() for c in r.contradictions}
    assert {"ordering_conflict", "attribute_conflict"} <= conflicts
    copies = [e for e in L.evidence if e.is_duplicate]
    dups = [e for e in copies if e.id in rec.reliability] or copies
    if dups[0].id not in rec.reliability:
        rec = reconstruct(items + copies, L.evidence)
    assert dups and all(rec.reliability[e.id].components["duplicate_factor"] == 0 for e in dups)
    top = rec.hypotheses[0]
    assert "tolerance widened" in " ".join(top.reasoning)


def test_blocked_transfer_contradicts_exfiltration():
    t = [ev(1, 0, "file_access", user="u", device="fs", file_path="/shares/finance/a.xlsx", source="endpoint")]
    t += [ev(i, i * 0.2, "file_access", user="u", device="fs", file_path=f"/shares/finance/{i}.xlsx", source="endpoint")
          for i in range(2, 12)]
    out = ev(20, 5, "network_connection", device="fs", src_ip="10.0.0.5", dst_ip="203.0.113.80", dst_port=4444,
             bytes_out=400_000_000, outcome="established", source="endpoint", process="rclone.exe")
    blocked = ev(21, 5.01, "network_connection", device="fs", src_ip="10.0.0.5", dst_ip="203.0.113.80", dst_port=4444,
                 bytes_out=0, outcome="blocked", source="network")
    items = t + [out]
    a = reconstruct(items, items)
    b = reconstruct(items + [blocked], items + [blocked])
    ha = next(h for h in a.hypotheses if h.template_key == "data_exfiltration")
    hb = next(h for h in b.hypotheses if h.template_key == "data_exfiltration")
    assert 21 in hb.contradicting and hb.contradiction > 0
    assert hb.confidence < ha.confidence


def test_counterfactual_analyses(detector):
    L, items, rec = _investigate("multi_stage", 7, detector)
    ctx = rec.context()
    base = rec.hypotheses
    top = base[0]
    ex = cf.exclusion(ctx, base, entities=["ip:203.0.113.45"])
    assert ex["simulated"] and ex["removed_event_ids"]
    row = next(r for r in ex["comparison"]["rows"] if r["key"] == f"{top.template_key}|{top.anchor}")
    assert row["confidence_after"] is None or row["confidence_after"] <= row["confidence_before"]
    imp = cf.evidence_importance(ctx, base, max_events=15)
    assert imp["events"] and imp["stages"] and imp["notice"].startswith("Simulated")
    assert min(r["delta"] for r in imp["stages"]) < 0
    ts = cf.timestamp_sensitivity(ctx, base, jitter_seconds=300, samples=8)
    assert 0 <= ts["top_rank_stability"] <= 1 and ts["perturbed_event_ids"]
    disc = cf.discriminating_observation(ctx, base)
    assert disc["simulated"]
    assert all(c["hypothetical_event"] for c in disc["candidates"])
    # hypothetical probes never leak into the recorded evidence
    assert all(e.id > 0 for e in ctx.items)


def test_expansion_and_reconstruction_are_order_independent(detector):
    """Results must not depend on input order (or on Python's per-process hash seed)."""
    import random as _r

    L = load_scenario("contradictory", 8, detector)
    ev = L.evidence
    seeds = sorted(ev, key=lambda e: -(e.anomaly_score or 0))[:10]
    prof = build_profile(ev)
    rel = compute_reliability(ev, context=ev, profile=prof)
    a = expand_related(seeds, ev, rel)
    shuffled = ev[:]
    _r.Random(3).shuffle(shuffled)
    b = expand_related(list(reversed(seeds)), shuffled, rel)
    assert a == b
    items = seeds + [e for e in ev if e.id in a]
    r1 = reconstruct(items, ev, profile=prof)
    r2 = reconstruct(list(reversed(items)), shuffled, profile=prof)
    assert [(h.template_key, h.anchor, h.confidence) for h in r1.hypotheses] == \
           [(h.template_key, h.anchor, h.confidence) for h in r2.hypotheses]


def test_subsumption_prefers_the_more_complete_explanation(detector):
    _, _, rec = _investigate("multi_stage", 7, detector)
    keys = [h.template_key for h in rec.hypotheses]
    assert keys.index("multi_stage_intrusion") < keys.index("credential_compromise")
    cred = next(h for h in rec.hypotheses if h.template_key == "credential_compromise")
    if "subsumed_by" in cred.score_components:
        assert any("subsumption" in r for r in cred.reasoning)


def test_change_ticket_supports_first_time_admin_change():
    from app.engine.hypotheses import AnalysisContext, c_admin_pattern, p_admin_change

    e = ev(1, 0, "privilege_change", user="it.newadmin", device="adm-03", resource="group:x", outcome="success",
           message="Added user to helpdesk (ticket CHG-4821)")
    ctx = AnalysisContext([e], {}, build_profile([e]))
    assert p_admin_change(e, ctx, {}) == 0.7
    assert c_admin_pattern(e, ctx, {})[0] == 0.6
    no_ticket = dataclasses.replace(e, message="Added user to helpdesk")
    assert p_admin_change(no_ticket, ctx, {}) is None


def test_influential_evidence_matters_more_than_unrelated_noise(detector):
    """Removing the records the importance analysis ranks most influential must lower the top
    hypothesis more than removing the same number of records that do not support it."""
    L, items, rec = _investigate("multi_stage", 7, detector)
    ctx, base = rec.context(), rec.hypotheses
    key = f"{base[0].template_key}|{base[0].anchor}"
    imp = cf.evidence_importance(ctx, base, max_events=40)
    influential = [r["event_id"] for r in imp["events"] if r["role"] == "supporting"][:5]
    unrelated = [e.id for e in items if e.id not in base[0].supporting and e.id not in base[0].contradicting][:5]

    def delta(ids):
        row = next(r for r in cf.exclusion(ctx, base, event_ids=ids)["comparison"]["rows"] if r["key"] == key)
        return (row["confidence_after"] or 0.0) - row["confidence_before"]

    assert delta(influential) < 0
    assert delta(influential) < delta(unrelated)
