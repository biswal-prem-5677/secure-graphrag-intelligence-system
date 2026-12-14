# System Limitations & Engineering Boundaries

This document provides a transparent, empirical disclosure of current system limitations, known failure modes, architectural tradeoffs, and dependency advisories in the **Secure GraphRAG Knowledge Intelligence System**.

---

## 1. Retrieval & Graph Traversal Boundaries

1. **High-Degree Hub Node Expansion**:
   - Central ATT&CK entities such as `Cobalt Strike` (`S0154`) or `Command and Scripting Interpreter` (`T1059`) link to dozens of threat actors and malware families.
   - `GraphRetriever` applies `hub_degree_cap=60` and `max_paths=250` to bound latency and token usage; on the frozen 140-task ATT&CK v20.1 test set (`sha256:fcba70d00bfdab3d`, equal `1200`-token retrieval budget), this yields **98.2%** (`[97.0–99.1%]` 95% CI) overall Retrieval Recall@K (**96.5%** 2-hop, **98.9%** 3-hop, **100.0%** set-intersection), while keeping P95 latency at `396.3 ms`.
2. **Offline Fallback vs. Live Neo4j**:
   - When Neo4j is unreachable or disabled, retrieval automatically executes directed BFS over the cached in-memory NetworkX `MultiDiGraph` (`backend/app/graph/attack_enterprise_v20_1.json.gz`, 1,827 nodes, 20,957 edges).
   - While this preserves deterministic offline execution, full-text Cypher index scoring (`entityFulltext`) and horizontal graph scaling require a live Neo4j 5.x instance (verified continuously in the CI `live-stack-integration` job via `neo4j:5.20-community`).
3. **Dense Baseline Representation (`tfidf-lsa-128d-offline` vs Neural Embeddings)**:
   - `DenseVectorRetriever` in `evaluation/runners/run_vector_baseline.py` automatically uses neural `sentence-transformers/all-MiniLM-L6-v2` embeddings when `sentence-transformers` and `torch` are installed, falling back to `tfidf-lsa-128d-offline` (128-dim TruncatedSVD over TF-IDF n-grams) in lightweight offline environments and recording the exact `embedding_model` string in each run config. Local CPU-only runs without PyTorch record `tfidf-lsa-128d-offline`.

---

## 2. Verification & Calibration Boundaries

1. **Deterministic Rule-Based Verifier vs. Neural NLI**:
   - `ClaimVerifier` (`backend/app/evaluation/claim_verifier.py`) validates entities, directed edges, verb-to-relation families, negation phrases, and verbatim years/CVEs using deterministic regexes and topological graph lookups rather than a cross-encoder NLI model or external LLM judge.
   - Paraphrased passive constructions or implicit causal phrasing outside `VERB_TO_RELATION` / `NEGATION_PATTERN` may fall back to undirected or token-grounding checks.
2. **Direction-Flip Edge Case & Templated Verifier Benchmark Scope**:
   - On the 100-claim held-out `verifier_claims_160.jsonl` test split (`evaluation/results/verifier_calibration_results.json`), `ClaimVerifier` v2 achieved **99.0%** overall accuracy (`[97.0–100.0%]`) and **100%** accuracy on 7 of 8 categories, but **90.0%** (`1` miss) on `direction_flip` where subject and object names share a substring (for example `"BlackByte"` vs. `"BlackByte 2.0 Ransomware"`).
   - **Important scope caveat**: `verifier_claims_160.jsonl` consists of programmatic/templated ATT&CK claims matching known syntactic structures rather than arbitrary free-form prose from a live LLM. `evaluation/runners/run_real_llm_verifier_eval.py` provides the pipeline to generate >=100 real-LLM claims and export a human-labeled evaluation worksheet once an LLM API key or local Ollama model is supplied.
3. **Dev-Fitted Logistic Confidence Calibration (`Brier = 0.0159`, `ECE = 0.0748`)**:
   - Confidence weights (`backend/app/evaluation/confidence_weights.json`) are fitted by `scripts/fit_confidence.py` using `LogisticRegression` on the 60-claim dev split only (`Dev Brier = 0.0176`) and evaluated on the 100-claim held-out test split (`Brier = 0.0159`, `ECE = 0.0748`). Because both splits use templated claims, calibration must still be re-measured on real-LLM free-text outputs before quoting calibrated accuracy on live LLM deployments.
4. **Deterministic Mock Pipeline Check vs. Real-LLM Evaluation**:
   - Without external API keys configured (`GOOGLE_API_KEY`, `GROQ_API_KEY`, `OPENAI_API_KEY`, or local `Ollama`), `run_vector_baseline.py` and `run_full_eval.py` execute under `LLM_PROVIDER=mock` (`is_real_llm_benchmark: false`). While **Retrieval Recall@K** (`98.2%` vs `19.9%` BM25 vs `4.6%` Dense under equal `1200`-token budgets) reflects genuine topology traversal vs chunk retrieval, mock faithfulness/task completion metrics only verify pipeline wiring and are **not** a real-LLM comparison. Run `python evaluation/runners/run_vector_baseline.py --split test --provider gemini` (or `groq`/`openai`/`ollama`) with credentials for live model evaluation.

---

## 3. Security, Identity & Upstream Dependency Scope

1. **Upstream Dependency Advisories (Dependabot)**:
   - GitHub Dependabot flagged **7 upstream dependency vulnerabilities** on `starlette` (`< 1.3.1`). `requirements.txt` has been upgraded to `fastapi>=0.135.0` and `starlette>=1.3.1` (tested locally on `fastapi 0.165.2` / `starlette 1.10.0`, requiring Python `3.11+`); operators should keep `pip-audit` / `npm audit` and Dependabot checks active in CI.
2. **Regex-Based Input Validation as Defense-in-Depth**:
   - Pattern lists in `backend/app/security/validation.py` block known XSS, SQL/Cypher injection, and prompt-injection templates, but regex filters alone are never complete against novel obfuscated payloads; security relies primarily on parameterized Cypher/SQL queries, `<untrusted_context>` prompt boundaries, `sanitize_for_display()`, and strict claim verification.
3. **Single-Process In-Memory Cache Fallback**:
   - Without Redis configured, TTL query caching and fallback rate limiting live in process memory and are not shared across multiple API worker replicas.
