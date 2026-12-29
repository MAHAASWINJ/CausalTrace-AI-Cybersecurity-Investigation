"""The relationship-novelty detector and the evaluation on LANL-format logs."""
from __future__ import annotations

import numpy as np
import pandas as pd

from app.ml.novelty import DAY, NOVELTY_FEATURES, NoveltyModel, novelty_features
from app.research import lanl


def _logons(rows):
    t, user, ip, device = zip(*rows, strict=True)
    return pd.DataFrame({"id": range(len(rows)), "timestamp": pd.to_datetime(np.array(t, float), unit="s", utc=True),
                         "event_type": "login_success", "user": user, "src_ip": ip, "device": device})


def _office(days=3, users=30):
    return [(d * DAY + 8 * 3600 + h * 1800 + u, f"u{u}", f"pc{u}", f"srv{(u + h) % 5}")
            for d in range(days) for h in range(10) for u in range(users)]


def test_only_the_past_is_used():
    rows = _office()
    before = novelty_features(_logons(rows))
    after = novelty_features(_logons([*rows, (3 * DAY + 9e3, "u1", "pc7", "srv99")]))
    pd.testing.assert_frame_equal(before, after.iloc[: len(rows)])
    assert after.iloc[-1]["new_user_ip"] == 1 and after.iloc[-1]["new_user_device"] == 1


def test_one_computer_using_many_accounts_scores_highest():
    normal = _office()
    attack = [(3 * DAY + 9e3 + 60 * k, f"u{k}", "pc99", f"srv{k + 10}") for k in range(12)]
    f = novelty_features(_logons(normal + attack))
    train = np.arange(len(f)) < len(normal)
    late = np.arange(len(f)) >= len(normal) // 3
    m = NoveltyModel.fit(f[train & late], alert_rate=0.001)
    s = m.score(f)
    assert (s[len(normal) + 3:] > m.threshold).all() and (s[train & late] > m.threshold).mean() <= 0.001
    top = m.explain(f.iloc[[-1]])[0]
    assert top[0]["feature"] in NOVELTY_FEATURES and top[0]["contribution"] > 0


def test_lanl_evaluation_reads_the_label_column_and_opens_cases(tmp_path):
    rows = []
    for d in (7, 8):
        for h in range(12):
            for u in range(40):
                rows.append((d * DAY + h * 7200 + u, f"U{u}@DOM1", f"C{u}", f"C{500 + (u + h) % 6}", 0))
    for k in range(20):
        rows.append((8 * DAY + 50000 + 30 * k, f"U{k}@DOM1", "C999", f"C{700 + k}", 1))
    frame = pd.DataFrame([(int(t), u, u, s, d, "NTLM", "Network", "LogOn", "Success", a) for t, u, s, d, a in sorted(rows)],
                         columns=[*lanl.FIELDS, "is_attack"])
    frame.to_csv(tmp_path / "data.csv", index=False)
    r = lanl.evaluate(tmp_path, draws=1, cases=3)
    heldout = r["novelty"]["heldout_users"]
    assert heldout["attacks"] > 0 and heldout["recall"] >= 0.6 and heldout["roc_auc"] > 0.95
    assert r["setup"]["attack_source_computers_on_test_day"] == 1 and r["hypotheses"]["attack_cases"] >= 1
