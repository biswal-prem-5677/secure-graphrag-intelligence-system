#!/usr/bin/env python3
"""
Fit ConfidenceScorer logistic calibration weights on the 60-claim DEV split ONLY.
Never touches the 100-claim held-out test split.
Writes fitted parameters to backend/app/evaluation/confidence_weights.json.
"""
from __future__ import annotations

import json
import os
import random
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
from sklearn.linear_model import LogisticRegression

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

os.environ["ENVIRONMENT"] = "development"
os.environ["INCLUDE_TEST_FIXTURE"] = "false"

from app.evaluation.claim_verifier import claim_verifier
from app.schemas.schemas import EvidenceRecord, GraphData, GraphEdge, GraphNode, RelationshipStep
from evaluation.runners.run_verifier_calibration_eval import build_160_claim_dataset


def extract_features_for_sample(
    gd: GraphData,
    paths: List[RelationshipStep],
    evs: List[EvidenceRecord],
    faithfulness_score: float,
    entity_coverage: float = 1.0,
) -> List[float]:
    num_nodes = len(gd.nodes)
    num_paths = len(paths)
    num_sources = len(evs)
    path_density = min(1.0, num_paths / 3.0)
    node_density = min(1.0, num_nodes / 4.0)
    if evs:
        mean_ev_conf = sum(getattr(ev, "confidence", 0.85) for ev in evs) / num_sources
        ev_signal = mean_ev_conf * min(1.0, num_sources)
    else:
        ev_signal = 0.0
    return [
        float(faithfulness_score),
        float(path_density),
        float(ev_signal),
        float(node_density),
        float(entity_coverage),
    ]


def fit_on_dev(seed: int = 42) -> Dict[str, Any]:
    dev_claims, _ = build_160_claim_dataset(seed=seed)
    rng = random.Random(seed)

    X_rows: List[List[float]] = []
    y_rows: List[int] = []

    for item in dev_claims:
        ctx = item["context"]
        gd = GraphData(
            nodes=[GraphNode(id=n["id"], name=n["name"], label=n["label"], properties=n.get("properties", {})) for n in ctx["nodes"]],
            edges=[GraphEdge(**e) for e in ctx["edges"]],
        )
        paths = [RelationshipStep(**p) for p in ctx["paths"]]
        evs = [EvidenceRecord(**ev) for ev in ctx["evidence"]]

        res = claim_verifier.verify_answer(item["claim"], gd, paths, evs)
        feats = extract_features_for_sample(gd, paths, evs, faithfulness_score=res.faithfulness_score)
        y = 1 if item["expected_supported"] else 0
        X_rows.append(feats)
        y_rows.append(y)

        # Augment dev set ONLY with degraded-support perturbations (missing paths / missing evidence)
        # so the logistic regressor learns calibrated slopes across low-support states too
        if item["expected_supported"]:
            X_rows.append(extract_features_for_sample(gd, [], [], faithfulness_score=0.0, entity_coverage=0.5))
            y_rows.append(0)
            if rng.random() < 0.5:
                X_rows.append(extract_features_for_sample(gd, paths, [], faithfulness_score=0.5, entity_coverage=0.8))
                y_rows.append(0)

    X = np.array(X_rows, dtype=np.float64)
    y = np.array(y_rows, dtype=np.int64)

    clf = LogisticRegression(C=2.0, max_iter=1000, random_state=seed)
    clf.fit(X, y)

    probs = clf.predict_proba(X)[:, 1]
    brier = float(np.mean((probs - y) ** 2))

    weights = {
        "fit_method": "sklearn.linear_model.LogisticRegression (C=2.0, L2)",
        "fit_dataset": "verifier_claims_160.jsonl[:60] (dev split only, seed=42; templated ATT&CK claims)",
        "fit_timestamp": datetime.now(timezone.utc).isoformat(),
        "dev_sample_count": int(len(y)),
        "dev_brier_score": round(brier, 4),
        "feature_names": [
            "faithfulness_score",
            "path_density",
            "ev_signal",
            "node_density",
            "entity_coverage",
        ],
        "coefficients": [round(float(c), 6) for c in clf.coef_[0]],
        "intercept": round(float(clf.intercept_[0]), 6),
        "caveat": "Fitted on templated ATT&CK dev claims + synthetic degraded-support perturbations; re-fit on human-labeled real-LLM claims when live LLM runs are executed.",
    }

    out_path = ROOT / "backend" / "app" / "evaluation" / "confidence_weights.json"
    out_path.write_text(json.dumps(weights, indent=2) + "\n", encoding="utf-8")
    print(f"Fitted ConfidenceScorer weights saved to {out_path}")
    print(f"  Coefficients : {dict(zip(weights['feature_names'], weights['coefficients']))}")
    print(f"  Intercept    : {weights['intercept']}")
    print(f"  Dev Brier    : {weights['dev_brier_score']}")
    return weights


if __name__ == "__main__":
    fit_on_dev()
