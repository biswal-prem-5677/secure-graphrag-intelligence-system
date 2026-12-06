# System Limitations & Engineering Boundaries

This document provides a transparent, empirical disclosure of current system limitations, known failure modes, architectural tradeoffs, and dependency advisories in the **Secure GraphRAG Knowledge Intelligence System**.

---

## 1. Retrieval & Graph Traversal Boundaries

1. **High-Degree Hub Node Expansion**:
   - Central ATT&CK entities such as `Cobalt Strike` (`S0154`) or `Command and Scripting Interpreter` (`T1059`) link to dozens of threat actors and malware families.
   - `GraphRetriever` applies `hub_degree_cap=60` and `max_paths=250` to bound latency and token usage; on the frozen 140-task ATT&CK v20.1 test set, this yields **98.2%** (`[97.0–99.1%]` 95% CI) overall Retrieval Recall@K (**96.5%** 2-hop, **98.9%** 3-hop, **100.0%** set-intersection), while keeping P95 latency at `664.9 ms`.
2. **Offline Fallback vs. Live Neo4j**:
   - When Neo4j is unreachable or disabled, retrieval automatically executes directed BFS over the cached in-memory NetworkX `MultiDiGraph` (`backend/app/graph/attack_enterprise_v20_1.json.gz`, 1,827 nodes, 20,957 edges).
   - While this preserves deterministic CI and offline execution, full-text Cypher index scoring (`entityFulltext`) and horizontal graph scaling require a live Neo4j 5.x instance.
3. **Dense Baseline Representation**:
   - The `Dense LSA Vector-RAG` baseline in `evaluation/runners/run_vector_baseline.py` uses 128-dimensional TruncatedSVD over TF-IDF n-grams rather than a GPU neural embedding model (e.g., BGE or OpenAI `text-embedding-3`), keeping benchmarks dependency-light and offline-reproducible while under-representing neural dense retrieval ceilings.

---

## 2. Verification & Calibration Boundaries

1. **Deterministic Rule-Based Verifier vs. Neural NLI**:
   - `ClaimVerifier` (`backend/app/evaluation/claim_verifier.py`) validates entities, directed edges, verb-to-relation families, negation phrases, and verbatim years/CVEs using deterministic regexes and topological graph lookups rather than a cross-encoder NLI model or external LLM judge.
   - Paraphrased passive constructions or implicit causal phrasing outside `VERB_TO_RELATION` / `NEGATION_PATTERN` may fall back to undirected or token-grounding checks.
2. **Direction-Flip Edge Case on Substring Entity Names**:
   - On the 100-claim held-out `verifier_claims_160.jsonl` test split (`evaluation/results/verifier_calibration_results.json`), `ClaimVerifier` v2 achieved **99.0%** overall accuracy (`[97.0–100.0%]`) and **100%** accuracy on 7 of 8 categories, but **90.0%** (`1` miss) on `direction_flip`.
   - When subject and object names share a substring (for example `"BlackByte"` vs. `"BlackByte 2.0 Ransomware"`), substring containment checks in `_pair_matches_dir` can match both orientations and fail to reject a reversed claim.
3. **Confidence Calibration ECE (`0.2484`)**:
   - While `ConfidenceScorer.score_continuous()` achieves a **0.0773** Brier Score (satisfying the `< 0.15` gate), its Expected Calibration Error (**ECE = `0.2484`**) indicates that raw Platt logistic probabilities can be over-confident or under-confident across intermediate probability bins and warrant isotonic/temperature recalibration on larger live-LLM evaluation sets.
4. **Deterministic Mock vs. Live Foundation Model Evaluation**:
   - CI benchmarks and zero-credential runs execute under `LLM_PROVIDER=mock`, which synthesizes deterministic claims directly from retrieved graph relationship paths (`98.3%` answered faithfulness on `attack_v20_1_test.jsonl`, `100.0%` M2 faithfulness in `full_eval_results.json`) rather than stochastic generative synthesis. Live provider testing (Gemini, Groq, OpenAI, Ollama) is required to measure real-world free-text fluency and prompt-following variance.

---

## 3. Security, Identity & Upstream Dependency Scope

1. **Upstream Dependency Advisories (Dependabot)**:
   - GitHub Dependabot flagged **7 upstream dependency vulnerabilities** on `starlette` (`< 1.3.1`). `requirements.txt` has been upgraded to `fastapi>=0.135.0` and `starlette>=1.3.1` (tested locally on `fastapi 0.165.2` / `starlette 1.10.0`, requiring Python `3.11+`); operators should keep `pip-audit` / `npm audit` and Dependabot checks active in CI.
2. **Regex-Based Input Validation as Defense-in-Depth**:
   - Pattern lists in `backend/app/security/validation.py` block known XSS, SQL/Cypher injection, and prompt-injection templates, but regex filters alone are never complete against novel obfuscated payloads; security relies primarily on parameterized Cypher/SQL queries, `<untrusted_context>` prompt boundaries, `sanitize_for_display()`, and strict claim verification.
3. **Single-Process In-Memory Cache Fallback**:
   - Without Redis configured, TTL query caching and fallback rate limiting live in process memory and are not shared across multiple API worker replicas.
