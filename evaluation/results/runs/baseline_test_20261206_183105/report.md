# Empirical Multi-Hop Comparative Evaluation Report

**Timestamp**: 2026-12-06T18:31:05.160247+00:00 | **Commit**: `7550533`  
**Dataset**: `evaluation/datasets/attack_v20_1_test.jsonl` (140 programmatic held-out tasks, `sha256:3c713a8a43816407`)  
**Knowledge Graph**: Official MITRE ATT&CK® Enterprise v20.1 (1827 nodes, 20957 edges)

## 1. Head-to-Head Summary (Shared Exact Canonical Matcher & Empirical ClaimVerifier)

| Canonical Metric | Secure GraphRAG | Plain BM25 Chunk RAG | Dense LSA Vector-RAG |
| :--- | :---: | :---: | :---: |
| **Retrieval Recall@K (95% CI)** | **98.2%** [97.0–99.1%] | 8.5% [5.1–12.3%] | 2.3% [1.2–3.6%] |
| **Task Completion Rate** | **98.3%** | 6.8% | 0.9% |
| **Generation Faithfulness (Answered)** | 0.98 | 0.91 | 0.93 |
| **Hallucination Rate (Answered)** | 1.7% | 8.6% | 7.3% |
| **Refusal F1 (Ungrounded Probes)** | **0.93** | 0.00 | 0.00 |
| **Latency P50** | 199.2 ms | 147.9 ms | 12.0 ms |
| **Latency P95** | 664.9 ms | 304.4 ms | 32.5 ms |

## 2. Per-Category / Per-Hop Retrieval Recall Breakdown

| Task Category | Secure GraphRAG | Plain BM25 Chunk RAG | Dense LSA Vector-RAG |
| :--- | :---: | :---: | :---: |
| **2-Hop (`Actor -> Software -> Technique`)** | **96.5%** | 3.7% | 3.0% |
| **3-Hop (`Actor -> SW -> Tech <- Mitigation`)** | **98.9%** | 0.0% | 0.0% |
| **Set Intersection (`Actor A ∩ Actor B`)** | **100.0%** | 34.2% | 5.6% |
