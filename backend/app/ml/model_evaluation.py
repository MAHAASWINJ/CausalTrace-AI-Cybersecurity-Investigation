"""Classification metrics against labelled data. Values are computed, never assumed."""
from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def accuracy_from_confusion(cm: dict[str, int]) -> dict[str, float]:
    """Accuracy and balanced accuracy (mean of TPR and TNR, robust to class imbalance)."""
    tn, fp, fn, tp = (int(cm.get(k, 0)) for k in ("tn", "fp", "fn", "tp"))
    n = tn + fp + fn + tp
    rates = [r for r in (tp / (tp + fn) if tp + fn else None, tn / (tn + fp) if tn + fp else None) if r is not None]
    return {"accuracy": (tp + tn) / n if n else 0.0, "balanced_accuracy": sum(rates) / len(rates) if rates else 0.0}


def classification_metrics(y_true: list[bool] | np.ndarray, y_pred: list[bool] | np.ndarray,
                           scores: list[float] | np.ndarray | None = None) -> dict[str, Any]:
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_pred, dtype=int)
    if len(yt) == 0:
        raise ValueError("no labelled samples")
    tn, fp, fn, tp = confusion_matrix(yt, yp, labels=[0, 1]).ravel()
    out: dict[str, Any] = {
        "precision": float(precision_score(yt, yp, zero_division=0)),
        "recall": float(recall_score(yt, yp, zero_division=0)),
        "f1": float(f1_score(yt, yp, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        **accuracy_from_confusion({"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "n_samples": int(len(yt)),
        "n_positive": int(yt.sum()),
        "roc_auc": None,
        "pr_auc": None,
    }
    if scores is not None and 0 < yt.sum() < len(yt):
        s = np.asarray(scores, dtype=float)
        out["roc_auc"] = float(roc_auc_score(yt, s))
        out["pr_auc"] = float(average_precision_score(yt, s))
    return out
