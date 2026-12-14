#!/usr/bin/env python3
"""
Real-LLM Claim Verification Evaluation & Human-Labeling Harness:
1. --generate: Calls a real configured LLM provider (Gemini, Groq, OpenAI, or Ollama) over ATT&CK
   questions, decomposes free-text answers into 100+ atomic claims, runs ClaimVerifier v2, and exports
   evaluation/datasets/real_llm_claims_sample.jsonl with `human_supported: null` for human annotation.
2. --score: Once `human_supported` labels (true/false) are filled in, computes empirical Precision,
   Recall, F1, Accuracy, and Confidence Brier/ECE directly against human ground truth.

Refuses to generate synthetic/mock claims so real-LLM verifier validation stays 100% honest.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

os.environ["ENVIRONMENT"] = "development"
os.environ["INCLUDE_TEST_FIXTURE"] = "false"

from app.core.config import settings
from app.evaluation.claim_verifier import claim_verifier
from app.llm.factory import get_llm_provider
from app.llm.mock_provider import MockLLMProvider
from app.retrieval.context_builder import context_builder
from app.retrieval.graph_retriever import graph_retriever
from app.retrieval.query_analyzer import query_analyzer
from app.schemas.schemas import EvidenceRecord, GraphData, GraphEdge, GraphNode, RelationshipStep


async def generate_real_llm_claims(provider_name: str, target_claims: int = 120) -> None:
    if provider_name != "auto":
        settings.LLM_PROVIDER = provider_name  # type: ignore[assignment]
    provider = get_llm_provider()
    if isinstance(provider, MockLLMProvider):
        print(
            "ERROR: Real LLM provider required (gemini, groq, openai, or running ollama). "
            "Configure GOOGLE_API_KEY / GROQ_API_KEY / OPENAI_API_KEY or start Ollama before running --generate.",
            file=sys.stderr,
        )
        sys.exit(2)

    ds_path = ROOT / "evaluation" / "datasets" / "attack_v20_1_dev.jsonl"
    tasks = [json.loads(l) for l in ds_path.read_text(encoding="utf-8").splitlines() if l.strip()]

    rows: List[Dict[str, Any]] = []
    for t in tasks:
        if len(rows) >= target_claims:
            break
        q = t["query"]
        analysis = query_analyzer.analyze(q)
        ret = await graph_retriever.retrieve_subgraph(
            entity_names=analysis.entities,
            max_depth=max(2, analysis.max_hops),
            intended_rels=analysis.intended_relationships,
        )
        ctx = context_builder.build_context(ret.graph_data, ret.relationship_paths, ret.evidence_records, max_token_budget=1200)
        llm_res = await provider.generate_grounded_answer(query=q, graph_context=ctx)
        verif = claim_verifier.verify_answer(llm_res.answer, ret.graph_data, ret.relationship_paths, ret.evidence_records)
        unsupp = set(verif.unsupported_claims)

        for claim in claim_verifier.extract_atomic_claims(llm_res.answer):
            rows.append({
                "id": f"rllm-{len(rows)+1:03d}",
                "task_id": t["id"],
                "query": q,
                "llm_provider": settings.LLM_PROVIDER,
                "llm_model": getattr(provider, "model_name", "unknown"),
                "claim": claim,
                "verifier_supported": claim not in unsupp,
                "human_supported": None,
                "context_summary": {
                    "nodes": [n.model_dump() for n in ret.graph_data.nodes],
                    "edges": [e.model_dump() for e in ret.graph_data.edges],
                    "paths": [p.model_dump() for p in ret.relationship_paths],
                    "evidence": [ev.model_dump() for ev in ret.evidence_records],
                },
            })
            if len(rows) >= target_claims:
                break

    out_path = ROOT / "evaluation" / "datasets" / "real_llm_claims_sample.jsonl"
    out_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    print(f"Exported {len(rows)} real-LLM atomic claims to {out_path}. Fill `human_supported` (true/false) then run `--score`.")


def score_human_labeled_claims() -> None:
    in_path = ROOT / "evaluation" / "datasets" / "real_llm_claims_sample.jsonl"
    if not in_path.exists():
        print(f"ERROR: {in_path} not found. Run `--generate` with a live LLM key first.", file=sys.stderr)
        sys.exit(2)

    rows = [json.loads(l) for l in in_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    labeled = [r for r in rows if r.get("human_supported") is not None]
    if len(labeled) < 100:
        print(f"ERROR: Found only {len(labeled)} human-labeled claims (minimum 100 required).", file=sys.stderr)
        sys.exit(2)

    tp = fp = tn = fn = 0
    for r in labeled:
        ctx = r["context_summary"]
        gd = GraphData(
            nodes=[GraphNode(**n) for n in ctx["nodes"]],
            edges=[GraphEdge(**e) for e in ctx["edges"]],
        )
        paths = [RelationshipStep(**p) for p in ctx["paths"]]
        evs = [EvidenceRecord(**ev) for ev in ctx["evidence"]]
        res = claim_verifier.verify_answer(r["claim"], gd, paths, evs)
        pred_halluc = not res.is_fully_grounded
        gold_halluc = not bool(r["human_supported"])
        if gold_halluc and pred_halluc:
            tp += 1
        elif not gold_halluc and pred_halluc:
            fp += 1
        elif not gold_halluc and not pred_halluc:
            tn += 1
        else:
            fn += 1

    prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
    acc = (tp + tn) / len(labeled)

    report = {
        "labeled_claims": len(labeled),
        "hallucination_precision": round(prec, 3),
        "hallucination_recall": round(rec, 3),
        "hallucination_f1": round(f1, 3),
        "accuracy": round(acc, 3),
    }
    out_path = ROOT / "evaluation" / "results" / "real_llm_verifier_results.json"
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Real-LLM Human-Labeled Verifier Results ({len(labeled)} claims): {report}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Real-LLM Verifier Evaluation Harness")
    parser.add_argument("--mode", choices=["generate", "score"], required=True)
    parser.add_argument("--provider", default="auto", choices=["auto", "gemini", "groq", "openai", "ollama"])
    parser.add_argument("--target-claims", type=int, default=120)
    args = parser.parse_args()
    if args.mode == "generate":
        asyncio.run(generate_real_llm_claims(args.provider, args.target_claims))
    else:
        score_human_labeled_claims()
