from __future__ import annotations

import numpy as np
import pytest

from app.ml.anomaly_detector import AnomalyDetector, DetectorConfig, ModelIntegrityError
from app.ml.feature_extractor import NUMERIC_FEATURES, events_to_frame, extract_features
from app.ml.model_evaluation import classification_metrics
from app.research.harness import normalized_rows
from app.research.synthetic import generate
from tests.conftest import run_jobs


def test_feature_windows_count_past_failures():
    rows = normalized_rows(generate("suspicious_auth", seed=11))
    F = extract_features(events_to_frame(rows))
    assert set(NUMERIC_FEATURES) <= set(F.columns)
    attack = [r["id"] for r in rows if r["gt_stage"] == "credential_attack"]
    benign_fail = [r["id"] for r in rows if r["event_type"] == "login_failure" and not r["gt_malicious"]]
    assert F.loc[attack, "ip_fail_1h"].max() >= 20
    if benign_fail:
        assert F.loc[benign_fail, "ip_fail_1h"].max() <= 3
    assert not F[NUMERIC_FEATURES].isna().any().any()


def test_detector_is_reproducible_and_separates_attacks():
    train = extract_features(events_to_frame(normalized_rows(generate("normal", seed=500))))
    test_rows = normalized_rows(generate("multi_stage", seed=12))
    F = extract_features(events_to_frame(test_rows))
    a = AnomalyDetector(DetectorConfig(random_state=1)).fit(train).score(F)
    b = AnomalyDetector(DetectorConfig(random_state=1)).fit(train).score(F)
    np.testing.assert_allclose(a.raw, b.raw)
    labels = {r["id"]: bool(r["gt_malicious"]) for r in test_rows}
    m = classification_metrics([labels[i] for i in a.event_ids], a.is_anomaly, a.raw)
    # recorded behaviour on synthetic data; the threshold is deliberately loose (not a performance claim)
    assert m["roc_auc"] > 0.9
    assert 0 <= a.normalized.min() and a.normalized.max() <= 1


def test_explanations_reference_features():
    train = extract_features(events_to_frame(normalized_rows(generate("normal", seed=501))))
    det = AnomalyDetector().fit(train)
    rows = normalized_rows(generate("suspicious_auth", seed=13))
    F = extract_features(events_to_frame(rows))
    res = det.score(F)
    top = res.event_ids[int(np.argmax(res.raw))]
    contribs = det.explain(F.loc[top])
    assert contribs and all({"feature", "value", "reference", "contribution"} <= set(c) for c in contribs)
    assert contribs[0]["contribution"] >= contribs[-1]["contribution"]


def test_metrics_match_hand_computation():
    y = [1, 1, 0, 0, 0, 1]
    p = [1, 0, 0, 1, 0, 1]
    m = classification_metrics(y, p, [0.9, 0.4, 0.1, 0.7, 0.2, 0.8])
    assert m["confusion_matrix"] == {"tn": 2, "fp": 1, "fn": 1, "tp": 2}
    assert m["precision"] == pytest.approx(2 / 3)
    assert m["recall"] == pytest.approx(2 / 3)
    assert m["false_positive_rate"] == pytest.approx(1 / 3)
    assert m["roc_auc"] == pytest.approx(8 / 9)
    assert m["accuracy"] == pytest.approx(4 / 6)
    assert m["balanced_accuracy"] == pytest.approx((2 / 3 + 2 / 3) / 2)
    assert classification_metrics([0, 0], [0, 1])["roc_auc"] is None  # undefined without both classes
    # A model that flags nothing looks accurate on imbalanced data; balanced accuracy exposes it.
    lazy = classification_metrics([1] + [0] * 19, [0] * 20)
    assert lazy["accuracy"] == pytest.approx(0.95)
    assert lazy["balanced_accuracy"] == pytest.approx(0.5)


def test_tampered_model_artifact_is_refused(tmp_path):
    train = extract_features(events_to_frame(normalized_rows(generate("normal", seed=502, days=1))))
    det = AnomalyDetector(DetectorConfig(n_estimators=20)).fit(train)
    path = tmp_path / "m.joblib"
    sha = det.save(path)
    assert AnomalyDetector.load(path, sha).threshold == det.threshold
    path.write_bytes(path.read_bytes() + b"tamper")
    with pytest.raises(ModelIntegrityError):
        AnomalyDetector.load(path, sha)


def test_training_detection_and_evaluation_api(client, analyst):
    tr = client.post("/api/v1/datasets/generate", headers=analyst, json={"scenario": "normal", "seed": 900}).json()
    te = client.post("/api/v1/datasets/generate", headers=analyst, json={"scenario": "multi_stage", "seed": 901}).json()
    r = client.post("/api/v1/anomaly/train", headers=analyst, json={"dataset_ids": [tr["dataset"]["id"]]})
    assert r.status_code == 200, r.text
    model = r.json()
    assert model["is_active"] and model["n_training_samples"] == tr["report"]["accepted"]
    r = client.post("/api/v1/anomaly/detect", headers=analyst, json={"dataset_id": te["dataset"]["id"]})
    assert r.status_code == 200, r.text
    det = r.json()
    assert det["n_events"] == te["report"]["accepted"] and det["n_anomalies"] > 0 and "evaluation_id" in det
    ev = client.get(f"/api/v1/anomaly/evaluations?model_version_id={model['id']}", headers=analyst).json()[0]
    assert ev["n_positive"] == te["truth"]["n_malicious"]
    cm = ev["confusion_matrix"]
    assert cm["tp"] + cm["fn"] == ev["n_positive"] and sum(cm.values()) == ev["n_samples"]
    res = client.get(f"/api/v1/anomaly/results?dataset_id={te['dataset']['id']}&page_size=5", headers=analyst).json()
    scores = [i["anomaly_score"] for i in res["items"]]
    assert scores == sorted(scores, reverse=True) and res["items"][0]["explanation"]
    # background job variant
    r = client.post("/api/v1/anomaly/detect", headers=analyst, json={"dataset_id": te["dataset"]["id"], "background": True})
    run_jobs()
    job = client.get(f"/api/v1/anomaly/jobs/{r.json()['job_id']}", headers=analyst).json()
    assert job["status"] == "completed", job


def test_config_comparison_does_not_change_active_model(client, analyst):
    tr = client.post("/api/v1/datasets/generate", headers=analyst, json={"scenario": "normal", "seed": 910, "days": 2}).json()
    te = client.post("/api/v1/datasets/generate", headers=analyst,
                     json={"scenario": "suspicious_auth", "seed": 911, "days": 2}).json()
    client.post("/api/v1/anomaly/train", headers=analyst, json={"dataset_ids": [tr["dataset"]["id"]]})
    active_before = [m for m in client.get("/api/v1/anomaly/models", headers=analyst).json() if m["is_active"]]
    r = client.post("/api/v1/anomaly/compare", headers=analyst, json={
        "train_dataset_ids": [tr["dataset"]["id"]], "eval_dataset_id": te["dataset"]["id"],
        "configs": [{"feature_set": "full", "n_estimators": 50}, {"feature_set": "basic", "n_estimators": 50}]})
    assert r.status_code == 200, r.text
    out = r.json()
    assert len(out) == 2 and all(o["evaluation"]["n_samples"] > 0 for o in out)
    active_after = [m for m in client.get("/api/v1/anomaly/models", headers=analyst).json() if m["is_active"]]
    assert [m["id"] for m in active_after] == [m["id"] for m in active_before]


def test_lanl_records_map_to_events_and_labels(tmp_path):
    import io

    import pandas as pd

    from app.research.lanl import extract, label, to_events

    lines = [
        "604799,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success\n",  # before the window
        "604800,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success\n",
        "604801,C9$@DOM1,C9$@DOM1,C9,C9,?,?,TGS,Success\n",  # machine account: dropped
        "691300,U1@DOM1,U1@DOM1,C7,C3,NTLM,Network,LogOn,Fail\n",
        "691301,U1@DOM1,U1@DOM1,C7,C3,?,?,LogOff,Success\n",
        "777600,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success\n",  # after the window
    ]
    redteam = {(691300, "U1@DOM1", "C7", "C3")}
    out = tmp_path / "lanl.csv"
    stats = extract(io.StringIO("".join(lines)), redteam, out)
    assert stats["events_kept"] == 3
    raw = pd.read_csv(out, dtype=str, keep_default_na=False)
    raw["time"] = raw["time"].astype(int)
    assert label(raw, redteam).tolist() == [False, True, False]
    ev = to_events(raw)
    assert ev["event_type"].tolist() == ["login_success", "login_failure", "logout"]
    assert ev["user"].tolist() == ["U1"] * 3 and ev["device"].tolist() == ["C2", "C3", "C3"]
