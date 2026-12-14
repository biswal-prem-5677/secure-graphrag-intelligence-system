# Multi-Hop Comparative Evaluation Report

**Timestamp**: 2026-12-14T13:23:37.792222+00:00 | **Commit**: `99454bc`  
**Dataset**: `evaluation/datasets/attack_v20_1_test.jsonl` (140 programmatic held-out tasks, `sha256:fcba70d00bfdab3d`)  
**Knowledge Graph**: Official MITRE ATT&CK® Enterprise v20.1 (1827 nodes, 20957 edges)  
**LLM Mode**: `DETERMINISTIC_MOCK_PIPELINE_CHECK` | **Embedding**: `tfidf-lsa-128d-offline` | **Equal Retrieval Budget**: `1200` tokens

> **Mock Sanity Check Warning**: `is_real_llm_benchmark = false` (`LLM_PROVIDER=mock`). GraphRAG and chunk-baseline generation metrics below exercise deterministic mock pipeline outputs, NOT live foundation model synthesis. Configure `GOOGLE_API_KEY`, `GROQ_API_KEY`, `OPENAI_API_KEY`, or local `Ollama` and run with `--provider <name>` for a real-LLM comparison.

## 1. Head-to-Head Summary (Equal Token Budget & Shared ClaimVerifier)

| Canonical Metric | Secure GraphRAG | Plain BM25 Chunk RAG | Dense Vector-RAG (tfidf-lsa-128d-offline) |
| :--- | :---: | :---: | :---: |
| **Retrieval Recall@K (95% CI)** | **98.2%** [97.0–99.1%] | 19.9% [14.5–26.0%] | 4.6% [2.7–6.7%] |
| **Task Completion Rate (mock)** | **100.0%** | 13.7% | 2.6% |
| **Generation Faithfulness (mock)** | 0.99 | 0.92 | 0.93 |
| **Hallucination Rate (mock)** | 0.7% | 7.9% | 7.3% |
| **Refusal F1 (Ungrounded Probes)** | **0.93** | 0.00 | 0.00 |
| **Latency P50** | 193.3 ms | 165.7 ms | 11.5 ms |
| **Latency P95** | 396.3 ms | 232.9 ms | 19.8 ms |

## 2. Per-Category / Per-Hop Retrieval Recall Breakdown

| Task Category | Secure GraphRAG | Plain BM25 Chunk RAG | Dense Vector-RAG |
| :--- | :---: | :---: | :---: |
| **2-Hop (`Actor -> Software -> Technique`)** | **96.5%** | 11.6% | 4.6% |
| **3-Hop (`Actor -> SW -> Tech <- Mitigation`)** | **98.9%** | 1.3% | 0.0% |
| **Set Intersection (`Actor A ∩ Actor B`)** | **100.0%** | 72.3% | 13.7% |
