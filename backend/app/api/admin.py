"""
Administrator Observability & Quality endpoints (Admin role only).
Reads real committed benchmark artifacts from evaluation/results/ rather than hardcoded metrics.
"""
import json
from pathlib import Path
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, Query
from app.core.alerts import alert_engine
from app.core.telemetry import telemetry_store
from app.models.feedback import UserFeedback, feedback_store
from app.models.user import User
from app.security.auth import require_admin

router = APIRouter(prefix="/api/v1/admin", tags=["Administrator Observability & Quality"])

_RESULTS_DIR = Path(__file__).resolve().parents[3] / "evaluation" / "results"


def _load_json(filename: str) -> Dict[str, Any]:
    path = _RESULTS_DIR / filename
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


@router.get("/observability")
async def get_admin_observability(
    current_user: User = Depends(require_admin),
) -> Dict[str, Any]:
    """Retrieve comprehensive real-time telemetry, token counts, and latency percentiles."""
    return telemetry_store.get_metrics()


@router.get("/quality")
async def get_admin_quality_metrics(
    current_user: User = Depends(require_admin),
) -> Dict[str, Any]:
    """Retrieve aggregated quality metrics, ratings, and hallucination reports."""
    metrics = feedback_store.get_metrics()
    return metrics.model_dump()


@router.get("/traces")
async def get_recent_traces(
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(require_admin),
) -> List[Dict[str, Any]]:
    """Retrieve recent investigation traces with stage timings and cost records."""
    return telemetry_store.get_recent_traces(limit=limit)


@router.get("/alerts")
async def get_alerts(
    current_user: User = Depends(require_admin),
) -> List[Dict[str, Any]]:
    """Retrieve active system health and anomaly detection alerts."""
    return alert_engine.get_active_alerts()


@router.get("/feedback-list", response_model=List[UserFeedback])
async def get_feedback_list(
    limit: int = Query(100, ge=1, le=200),
    current_user: User = Depends(require_admin),
) -> List[UserFeedback]:
    """List raw user feedback entries for quality triage (Admin only)."""
    return feedback_store.list_feedback(limit=limit)


def _get_evaluation_metrics_summary() -> List[Dict[str, Any]]:
    base = _load_json("baseline_comparison.json")
    calib = _load_json("verifier_calibration_results.json")
    full = _load_json("full_eval_results.json")

    if not base and not calib and not full:
        return [
            {
                "metric": "Evaluation Status",
                "score": 0,
                "status": "WARN",
                "detail": "No evaluation result JSONs found under evaluation/results/.",
            }
        ]

    gr = base.get("graphrag_metrics", {})
    meta = base.get("metadata", {})
    mode = meta.get("llm_mode", "mock" if not meta.get("llm_provider") or meta.get("llm_provider") == "mock" else meta["llm_provider"])
    rows: List[Dict[str, Any]] = []

    if gr:
        rec = gr.get("retrieval_recall_at_k", 0.0)
        ci = gr.get("retrieval_recall_95ci", [0.0, 0.0])
        rows.append({
            "metric": "M1 — Multi-Hop Retrieval Recall@K",
            "score": rec,
            "status": "PASS" if rec >= 0.85 else "WARN",
            "detail": f"Recall@K: {rec*100:.1f}% (95% CI [{ci[0]*100:.1f}–{ci[1]*100:.1f}%]) over {meta.get('total_tasks', '?')} ATT&CK v{meta.get('attack_version', '20.1')} tasks",
        })
        faith = gr.get("generation_faithfulness", 0.0)
        rows.append({
            "metric": f"M2 — Faithfulness ({mode})",
            "score": faith,
            "status": "PASS" if faith >= 0.90 else "WARN",
            "detail": f"Answered faithfulness ({mode}): {faith*100:.1f}% | Refusal F1: {gr.get('refusal_f1', 0.0):.2f}",
        })
        lat95 = gr.get("latency_p95_ms", 0.0)
        rows.append({
            "metric": "M5 — Latency P95",
            "score": lat95,
            "status": "PASS" if lat95 < 2500 else "FAIL",
            "detail": f"P50: {gr.get('latency_p50_ms', 0.0)} ms | P95: {lat95} ms (< 2500ms target)",
        })

    if calib:
        brier = calib.get("brier_score", 1.0)
        acc = calib.get("accuracy", 0.0)
        rows.append({
            "metric": "M3 — Verifier & Calibration (Templated Split)",
            "score": brier,
            "status": "PASS" if brier < 0.15 and acc >= 0.95 else "WARN",
            "detail": f"Accuracy: {acc*100:.1f}% | Brier: {brier:.4f} | ECE: {calib.get('ece', 0.0):.4f} (100 held-out templated claims)",
        })

    if full:
        m4_cost = full.get("m1_m5_primary_metrics", {}).get("m4_mean_cost_per_task", 0.0)
        rows.append({
            "metric": "M4 — Mean Cost Per Task (Mock Mode)",
            "score": m4_cost,
            "status": "PASS",
            "detail": f"Mean cost per task: ${m4_cost:.6f} (provider: {full.get('metadata', {}).get('provider_mode', 'MOCK')})",
        })

    return rows


@router.get("/evaluations")
async def get_evaluations(
    current_user: User = Depends(require_admin),
) -> List[Dict[str, Any]]:
    """Retrieve latest committed evaluation benchmark results (Admin only)."""
    return _get_evaluation_metrics_summary()


@router.post("/evaluations/run")
async def run_evaluations(
    current_user: User = Depends(require_admin),
) -> List[Dict[str, Any]]:
    """Return refreshed evaluation metrics summary from evaluation/results/ (Admin only)."""
    return _get_evaluation_metrics_summary()
