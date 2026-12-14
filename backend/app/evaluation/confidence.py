"""
ConfidenceScorer: Logistic confidence calibration scoring engine fitted on the 60-claim dev split
via scripts/fit_confidence.py (combining verifier faithfulness, graph path density,
evidence provenance confidence, node density, and entity coverage).
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Dict, List, Tuple
from app.schemas.schemas import ConfidenceLevel, EvidenceRecord, GraphData, RelationshipStep

_WEIGHTS_PATH = Path(__file__).resolve().parent / "confidence_weights.json"
_DEFAULT_COEFFS = [4.385175, 0.082477, 1.842317, 0.010983, 0.473069]
_DEFAULT_INTERCEPT = -5.008036


class ConfidenceScorer:
    """Computes logistic-calibrated confidence probabilities and discrete operational levels."""

    def __init__(self, weights_path: Path = _WEIGHTS_PATH) -> None:
        self.last_score: float = 0.0
        self.coefficients: List[float] = list(_DEFAULT_COEFFS)
        self.intercept: float = _DEFAULT_INTERCEPT
        self.fit_metadata: Dict[str, object] = {}

        if weights_path.exists():
            try:
                data = json.loads(weights_path.read_text(encoding="utf-8"))
                coefs = data.get("coefficients")
                if isinstance(coefs, list) and len(coefs) == 5:
                    self.coefficients = [float(c) for c in coefs]
                    self.intercept = float(data.get("intercept", _DEFAULT_INTERCEPT))
                    self.fit_metadata = {
                        "fit_method": data.get("fit_method"),
                        "fit_dataset": data.get("fit_dataset"),
                        "dev_brier_score": data.get("dev_brier_score"),
                    }
            except Exception:
                pass

    @staticmethod
    def _sigmoid(z: float) -> float:
        z_clamped = max(-20.0, min(20.0, z))
        return 1.0 / (1.0 + math.exp(-z_clamped))

    def score_continuous(
        self,
        graph_data: GraphData,
        relationship_paths: List[RelationshipStep],
        evidence_records: List[EvidenceRecord],
        faithfulness_score: float = 1.0,
        entity_coverage: float = 1.0,
        is_insufficient_answer: bool = False,
    ) -> Tuple[float, ConfidenceLevel, str]:
        """
        Compute calibrated confidence probability p in [0.0, 1.0] using LogisticRegression
        weights fitted on the dev split over:
          - verifier_support (faithfulness_score)
          - path_density (normalized count of verified relationship transitions)
          - evidence_quality (mean source confidence scaled by citation coverage)
          - node_density (normalized count of resolved nodes)
          - entity_coverage (ratio of resolved entities / graph nodes)
        """
        if is_insufficient_answer or not graph_data.nodes:
            self.last_score = 0.05
            return (
                0.05,
                ConfidenceLevel.INSUFFICIENT,
                "Insufficient evidence (p=0.05): No verified graph nodes or relationship paths exist in the intelligence base.",
            )

        num_nodes = len(graph_data.nodes)
        num_paths = len(relationship_paths)
        num_sources = len(evidence_records)

        path_density = min(1.0, num_paths / 3.0)
        node_density = min(1.0, num_nodes / 4.0)
        if evidence_records:
            mean_ev_conf = sum(getattr(ev, "confidence", 0.85) for ev in evidence_records) / num_sources
            ev_signal = mean_ev_conf * min(1.0, num_sources)
        else:
            ev_signal = 0.0

        features = [
            float(faithfulness_score),
            float(path_density),
            float(ev_signal),
            float(node_density),
            float(entity_coverage),
        ]
        logit = sum(w * x for w, x in zip(self.coefficients, features)) + self.intercept
        prob = round(self._sigmoid(logit), 4)
        self.last_score = prob

        if prob >= 0.75 and num_paths >= 1 and num_sources >= 1 and faithfulness_score >= 0.65:
            return (
                prob,
                ConfidenceLevel.HIGH,
                f"High confidence (p={prob:.2f}): Supported by {num_nodes} verified graph entities, {num_paths} relationship paths, and {num_sources} primary citation(s).",
            )

        if prob >= 0.45 and (num_paths >= 1 or num_sources >= 1):
            return (
                prob,
                ConfidenceLevel.MEDIUM,
                f"Medium confidence (p={prob:.2f}): Supported by {num_nodes} graph entities, {num_sources} sources, and {num_paths} relationship transitions.",
            )

        return (
            prob,
            ConfidenceLevel.LOW,
            f"Low confidence (p={prob:.2f}): Limited support ({num_nodes} node(s), {num_paths} path(s), {num_sources} source(s), faithfulness={faithfulness_score:.2f}).",
        )

    def score(
        self,
        graph_data: GraphData,
        relationship_paths: List[RelationshipStep],
        evidence_records: List[EvidenceRecord],
        is_insufficient_answer: bool = False,
        faithfulness_score: float = 1.0,
    ) -> Tuple[ConfidenceLevel, str]:
        """Score confidence returning (ConfidenceLevel, explanation) while updating self.last_score."""
        _, level, explanation = self.score_continuous(
            graph_data=graph_data,
            relationship_paths=relationship_paths,
            evidence_records=evidence_records,
            faithfulness_score=faithfulness_score,
            is_insufficient_answer=is_insufficient_answer,
        )
        return level, explanation


confidence_scorer = ConfidenceScorer()
