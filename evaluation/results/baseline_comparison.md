# Empirical Multi-Hop Comparative Evaluation Report

**Timestamp**: 2026-12-06T17:37:33.581064+00:00 | **Commit**: `dd61d0c`  
**Dataset**: `evaluation/datasets/attack_v20_1_test.jsonl` (140 programmatic held-out tasks, `sha256:3c713a8a43816407`)  
**Knowledge Graph**: Official MITRE ATT&CK® Enterprise v20.1 (1827 nodes, 20957 edges)

## 1. Head-to-Head Summary (Shared Exact Canonical Matcher & Empirical ClaimVerifier)

| Canonical Metric | Secure GraphRAG | Plain BM25 Chunk RAG | Dense LSA Vector-RAG |
| :--- | :---: | :---: | :---: |
| **Retrieval Recall@K (95% CI)** | **68.7%** [62.7–74.6%] | 8.5% [5.1–12.3%] | 2.3% [1.2–3.6%] |
| **Task Completion Rate** | **43.6%** | 6.8% | 0.9% |
| **Generation Faithfulness (Answered)** | 0.62 | 0.91 | 0.93 |
| **Hallucination Rate (Answered)** | 37.6% | 8.6% | 7.3% |
| **Refusal F1 (Ungrounded Probes)** | **0.93** | 0.00 | 0.00 |
| **Latency P50** | 85.2 ms | 79.8 ms | 7.3 ms |
| **Latency P95** | 204.3 ms | 111.0 ms | 9.2 ms |

## 2. Per-Category / Per-Hop Retrieval Recall Breakdown

| Task Category | Secure GraphRAG | Plain BM25 Chunk RAG | Dense LSA Vector-RAG |
| :--- | :---: | :---: | :---: |
| **2-Hop (`Actor -> Software -> Technique`)** | **63.0%** | 3.7% | 3.0% |
| **3-Hop (`Actor -> SW -> Tech <- Mitigation`)** | **60.8%** | 0.0% | 0.0% |
| **Set Intersection (`Actor A ∩ Actor B`)** | **94.8%** | 34.2% | 5.6% |
