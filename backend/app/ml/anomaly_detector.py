"""Anomaly detector with feature attribution.

Every event is scored by an Isolation Forest. With the default ``hybrid`` feature set, logons are scored by
relationship novelty instead (``novelty.py``): on the real LANL logs the forest ranks attacks high but flags
hundreds of normal logons for each of them. Other events get the higher of the forest's score and the volume
score of the same module. All parts are trained without attack labels."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from app.ml.feature_extractor import FEATURE_DESCRIPTIONS, FEATURE_SETS
from app.ml.novelty import AUTH_EVENTS, NOVELTY_FEATURES, VOLUME_FEATURES, NoveltyModel

MIN_TRAINING_LOGONS = 50  # fewer logons say too little about what is normal; the forest scores them then


class ModelIntegrityError(RuntimeError):
    pass


@dataclass
class DetectorConfig:
    n_estimators: int = 200
    contamination: float = 0.05
    max_samples: str | int | float = "auto"
    random_state: int = 42
    feature_set: str = "hybrid"
    alert_rate: float = 0.0005  # hybrid: share of normal logons that may alert

    def as_dict(self) -> dict[str, Any]:
        return {"n_estimators": self.n_estimators, "contamination": self.contamination,
                "max_samples": self.max_samples, "random_state": self.random_state, "feature_set": self.feature_set,
                "alert_rate": self.alert_rate}


@dataclass
class ScoreResult:
    event_ids: list[int]
    raw: np.ndarray
    normalized: np.ndarray
    is_anomaly: np.ndarray
    features: pd.DataFrame = field(repr=False)


class AnomalyDetector:
    def __init__(self, config: DetectorConfig | None = None):
        self.config = config or DetectorConfig()
        if self.config.feature_set not in FEATURE_SETS:
            raise ValueError(f"unknown feature_set {self.config.feature_set}")
        self.numeric, self.categorical = FEATURE_SETS[self.config.feature_set]
        self.pipeline: Pipeline | None = None
        self.threshold: float = 0.0
        self.score_lo: float = 0.0
        self.score_hi: float = 1.0
        self.reference: dict[str, Any] = {}
        self.novelty: NoveltyModel | None = None
        self.volume: NoveltyModel | None = None

    @property
    def forest_features(self) -> list[str]:
        return list(self.numeric) + list(self.categorical)

    @property
    def feature_names(self) -> list[str]:
        return self.forest_features + ([*NOVELTY_FEATURES, *VOLUME_FEATURES] if self.config.feature_set == "hybrid" else [])

    def _build(self) -> Pipeline:
        transformers = [("num", Pipeline([("impute", SimpleImputer(strategy="median")),
                                          ("scale", StandardScaler())]), list(self.numeric))]
        if self.categorical:
            transformers.append(("cat", Pipeline([
                ("impute", SimpleImputer(strategy="constant", fill_value="missing")),
                ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
            ]), list(self.categorical)))
        forest = IsolationForest(
            n_estimators=self.config.n_estimators, contamination=self.config.contamination,
            max_samples=self.config.max_samples, random_state=self.config.random_state, n_jobs=1,
        )
        return Pipeline([("prep", ColumnTransformer(transformers)), ("forest", forest)])

    def fit(self, features: pd.DataFrame) -> AnomalyDetector:
        if len(features) < 20:
            raise ValueError("at least 20 events are required to train the detector")
        X = features[self.forest_features]
        self.pipeline = self._build().fit(X)
        raw = -self.pipeline.score_samples(X)
        self.threshold = float(-self.pipeline.named_steps["forest"].offset_)
        self.score_lo = float(np.percentile(raw, 1))
        self.score_hi = float(np.percentile(raw, 99.9))
        self.reference = {c: float(X[c].median()) for c in self.numeric}
        self.reference.update({c: str(X[c].mode().iloc[0]) for c in self.categorical})
        self.novelty = self.volume = None
        if self.config.feature_set == "hybrid":
            logons = features["event_type"].isin(AUTH_EVENTS)
            if logons.sum() >= MIN_TRAINING_LOGONS:
                self.novelty = NoveltyModel.fit(features[logons], self.config.alert_rate)
            self.volume = NoveltyModel.fit(features[~logons], self.config.alert_rate, VOLUME_FEATURES)
        return self

    def _raw(self, X: pd.DataFrame) -> np.ndarray:
        assert self.pipeline is not None, "detector not fitted"
        return -self.pipeline.score_samples(X[self.forest_features])

    def normalize(self, raw: np.ndarray) -> np.ndarray:
        span = max(self.score_hi - self.score_lo, 1e-9)
        return np.clip((raw - self.score_lo) / span, 0.0, 1.0)

    def score(self, features: pd.DataFrame) -> ScoreResult:
        raw = self._raw(features)
        normalized, is_anomaly = self.normalize(raw), raw >= self.threshold
        if self.config.feature_set == "hybrid":
            # One scale for all scores: the alert limit of every model maps to the same value.
            at_limit = float(self.normalize(np.array([self.threshold]))[0])
            logons = features["event_type"].isin(AUTH_EVENTS).to_numpy()
            if self.volume is not None and self.volume.n and not logons.all():
                s = self.volume.score(features[~logons])
                normalized[~logons] = np.maximum(normalized[~logons], self.volume.normalize(s, at_limit))
                is_anomaly[~logons] |= s > self.volume.threshold
            if self.novelty is not None and logons.any():
                s = self.novelty.score(features[logons])
                normalized[logons] = self.novelty.normalize(s, at_limit)
                is_anomaly[logons] = s > self.novelty.threshold
            raw = self.score_lo + normalized * (self.score_hi - self.score_lo)
        return ScoreResult(event_ids=[int(i) for i in features.index], raw=raw, normalized=normalized,
                           is_anomaly=is_anomaly, features=features)

    def explain(self, row: pd.Series, top_k: int = 5) -> list[dict[str, Any]]:
        """Occlusion attribution: replace each feature with its training reference
        value and measure the change in anomaly score. Positive = the observed
        value made the event look more anomalous. This is a local, model-specific
        approximation, not a causal explanation."""
        return self.explain_many(pd.DataFrame([row]), top_k)[0]

    def explain_many(self, rows: pd.DataFrame, top_k: int = 5) -> list[list[dict[str, Any]]]:
        """``explain`` for several events, scored in one pass (each scoring call has a large fixed cost)."""
        if self.config.feature_set != "hybrid":
            return self._occlusion(rows, top_k)
        logons = rows["event_type"].isin(AUTH_EVENTS).to_numpy()
        by_novelty = logons & (self.novelty is not None)
        by_volume = np.zeros(len(rows), dtype=bool)
        if self.volume is not None and self.volume.n and not logons.all():
            by_volume[~logons] = self.volume.score(rows[~logons]) > self.volume.threshold
        out: list[list[dict[str, Any]]] = [[] for _ in range(len(rows))]
        # surprises add up to the score they explain; the forest is explained by occlusion
        for mask, explain in ((by_novelty, self.novelty and self.novelty.explain),
                              (by_volume, self.volume and self.volume.explain),
                              (~by_novelty & ~by_volume, self._occlusion)):
            if mask.any():
                for i, parts in zip(np.flatnonzero(mask), explain(rows[mask], top_k), strict=True):
                    out[i] = parts
        return out

    def _occlusion(self, rows: pd.DataFrame, top_k: int) -> list[list[dict[str, Any]]]:
        names = self.forest_features
        base = rows[names].reset_index(drop=True)
        k = len(names) + 1
        # Block layout per event: the observed row, then one variant per occluded feature.
        X = base.loc[base.index.repeat(k)].reset_index(drop=True)
        for j, f in enumerate(names, start=1):
            X.loc[j::k, f] = self.reference[f]
        for c in self.numeric:
            X[c] = X[c].astype(float)
        scores = self._raw(X).reshape(len(base), k)
        explanations = []
        for r in range(len(base)):
            out = []
            for j, f in enumerate(names, start=1):
                delta = float(scores[r, 0] - scores[r, j])
                if abs(delta) < 1e-6:
                    continue
                out.append({"feature": f, "value": _jsonable(base.at[r, f]), "reference": _jsonable(self.reference[f]),
                            "contribution": round(delta, 5), "description": FEATURE_DESCRIPTIONS.get(f, f)})
            out.sort(key=lambda d: d["contribution"], reverse=True)
            explanations.append(out[:top_k])
        return explanations

    # persistence -------------------------------------------------------
    def save(self, path: Path) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"config": self.config.as_dict(), "pipeline": self.pipeline, "threshold": self.threshold,
                     "score_lo": self.score_lo, "score_hi": self.score_hi, "reference": self.reference,
                     "novelty": self.novelty, "volume": self.volume}, path)
        return sha256_file(path)

    @classmethod
    def load(cls, path: Path, expected_sha256: str) -> AnomalyDetector:
        # joblib uses pickle: only artifacts produced by this service are loaded,
        # and their hash is verified against the database record first.
        if sha256_file(path) != expected_sha256:
            raise ModelIntegrityError(f"model artifact hash mismatch for {path.name}")
        data = joblib.load(path)
        det = cls(DetectorConfig(**data["config"]))
        det.pipeline = data["pipeline"]
        det.threshold, det.score_lo, det.score_hi = data["threshold"], data["score_lo"], data["score_hi"]
        det.reference = data["reference"]
        det.novelty, det.volume = data.get("novelty"), data.get("volume")
        return det


def risk_level(normalized: float, is_anomaly: bool, severity: str) -> str:
    if is_anomaly and normalized >= 0.85 and severity in ("high", "critical"):
        return "critical"
    if is_anomaly and (normalized >= 0.75 or severity in ("high", "critical")):
        return "high"
    if is_anomaly:
        return "medium"
    return "low"


def explanation_text(contribs: list[dict[str, Any]], is_anomaly: bool) -> str:
    if not contribs:
        return "No individual feature materially changed the anomaly score."
    parts = [f"{c['description']} = {c['value']} (typical {c['reference']})" for c in contribs[:3] if c["contribution"] > 0]
    lead = "Flagged as anomalous" if is_anomaly else "Scored below the anomaly threshold"
    return f"{lead}. Largest contributors: " + "; ".join(parts) + "." if parts else lead + "."


def _jsonable(v: Any) -> Any:
    if isinstance(v, (np.floating, float)):
        return round(float(v), 4)
    if isinstance(v, (np.integer,)):
        return int(v)
    return v


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
