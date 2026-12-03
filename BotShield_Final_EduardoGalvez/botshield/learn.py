"""Learned weights: logistic regression over the same components (needs numpy).

Used only for analysis (scripts/run_experiments.py): does learning the weights
beat the documented, hand-set noisy-OR -- and does it still help on an attack it
never saw in training?  Weights are constrained to be non-negative so the model
stays interpretable ("more of any warning sign never lowers risk") and monotone.
"""
from __future__ import annotations

import numpy as np

from .features import BEHAVIOR_COMPONENTS, DEVICE_COMPONENTS, WEIGHTS

FEATURES = list(DEVICE_COMPONENTS) + list(BEHAVIOR_COMPONENTS)


def to_matrix(rows):
    """rows: iterable of (component_dict, is_bot) -> X, y"""
    X = np.array([[c.get(f, 0.0) for f in FEATURES] for c, _ in rows], dtype=float)
    y = np.array([1.0 if b else 0.0 for _, b in rows])
    return X, y


def fit_logreg(X, y, l2=1e-3, iters=3000, lr=0.5):
    """Class-balanced, L2-regularised logistic regression with w >= 0 (projected GD)."""
    n, d = X.shape
    w, b = np.zeros(d), 0.0
    pos = max(1.0, y.sum())
    neg = max(1.0, n - y.sum())
    sw = np.where(y == 1, n / (2 * pos), n / (2 * neg))
    for _ in range(iters):
        z = X @ w + b
        p = 1 / (1 + np.exp(-np.clip(z, -30, 30)))
        g = sw * (p - y)
        w -= lr * (X.T @ g / n + l2 * w)
        b -= lr * g.mean()
        np.maximum(w, 0, out=w)
    return w, b


def predict(w, b, X):
    return 1 / (1 + np.exp(-np.clip(X @ w + b, -30, 30)))


def handset_score(X, weights="v2"):
    """The documented noisy-OR, evaluated on the same per-account component vectors."""
    wd = np.array([WEIGHTS[weights]["device"][f] for f in DEVICE_COMPONENTS])
    wb = np.array([WEIGHTS[weights]["behavior"][f] for f in BEHAVIOR_COMPONENTS])
    nd = len(DEVICE_COMPONENTS)
    D = X[:, :nd] @ wd
    B = X[:, nd:] @ wb
    return 1 - (1 - D) * (1 - B)
