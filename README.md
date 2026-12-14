<p align="center"><img src="https://raw.githubusercontent.com/biswal-prem-5677/secure-graphrag-intelligence-system/main/assets/banner.svg" alt="Secure GraphRAG Intelligence" width="100%"/></p>

# Secure GraphRAG Knowledge Intelligence System

[![CI Build](https://github.com/biswal-prem-5677/secure-graphrag-intelligence-system/actions/workflows/ci.yml/badge.svg)](https://github.com/biswal-prem-5677/secure-graphrag-intelligence-system/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)
[![Python: 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.135+-emerald.svg)](https://fastapi.tiangolo.com/)
[![Next.js](https://img.shields.io/badge/Next.js-16.3+-black.svg)](https://nextjs.org/)

Security-hardened GraphRAG cybersecurity threat-intelligence investigation platform featuring grounded reasoning, multi-hop Neo4j traversal, dev-fitted confidence scoring, and strict anti-hallucination guardrails.

---

## Key Features

- **Multi-Hop Graph Traversal**: Deep entity and relationship discovery across MITRE ATT&CK®, STIX 2.1, and custom threat models with automatic in-memory fallback.
- **Resilient LLM Routing**: Dynamic fallback chain supporting **Google Gemini**, **Groq**, **Ollama**, and **OpenAI**, with deterministic mock provider for zero-credential test pipelines.
- **Deterministic Anti-Hallucination**: Immediate short-circuiting on `EMPTY_RETRIEVAL` without invoking the LLM, paired with claim-level evidence grounding.
- **M1–M5 AI Quality Framework**: Automated metrics for Task Completion (M1), Faithfulness (M2), Hallucination Rate & Calibration (M3), Cost per Task (M4), and Latency P95 (M5).
- **Enterprise Defense & Security**: Token budget guards, input sanitization against prompt injection, circuit breaker failover, `PyJWT` authentication, and `httpOnly` cookie sessions.
- **Persistent Multi-User Persistence**: PostgreSQL-backed user management, saved investigations, role-based usage quotas, and subscriptions with SQLAlchemy 2.0 ORM (SQLite auto-fallback for development).
- **Multi-User Isolation & Anti-IDOR**: Server-side ownership enforcement on all user-scoped data with session context isolation and cache key scoping.
- **Hardened Registration & Authentication**: Reserved-username enforcement, invite-code / closed-production registration gating (`ALLOW_PUBLIC_REGISTRATION`, `REGISTRATION_INVITE_CODE`), bcrypt password hashing, and complete cookie-backed auth lifecycle (`register`, `login`, `me`, `logout`).
- **Distributed Redis Rate Limiting**: Sliding-window rate limiter with `TRUSTED_PROXY_IPS`-validated `X-Forwarded-For` extraction, `rediss://` TLS support, and fail-closed production semantics.
- **Clean Light-Themed Web Console**: Responsive Next.js 16 interface with live query console, login/register, usage billing, real-time observability telemetry, and evaluation runners.

---

## Architecture Overview

```
                      +------------------------------------------+
                      |         Next.js Web Console (App Router) |
                      |  (Dashboard, Observability, AI Quality)  |
                      +--------------------+---------------------+
                                           | HTTP / REST
                                           v
+--------------------------------------------------------------------------------+
|                         FastAPI Core Application Server                        |
|                                                                                |
|  +--------------------+   +-----------------------+   +---------------------+  |
|  | Security / Auth    |   | Query Orchestration   |   | Telemetry / Cache   |  |
|  | - JWT validation   |   | - Query Analyzer      |   | - Prometheus metrics|  |
|  | - Redis Limiter    |   | - Context Builder     |   | - Memory Store      |  |
|  | - Input sanitizer  |   | - Claim Verifier      |   | - TTL query cache   |  |
|  +--------------------+   +-----------+-----------+   +---------------------+  |
|                                       |                                        |
|                 +---------------------+---------------------+                  |
|                 |                                           |                  |
|                 v                                           v                  |
|  +------------------------------+            +------------------------------+  |
|  | Neo4j Graph Retrieval        |            | Resilient Multi-Provider LLM |  |
|  | - Multi-hop Cypher traversal |            | - Gemini / Groq / OpenAI     |  |
|  | - In-memory fallback graph   |            | - Ollama (Local) / Mock      |  |
|  +------------------------------+            +------------------------------+  |
+--------------------------------------------------------------------------------+
```

---

## Quickstart Guide

### 1. Prerequisites
- Python 3.11+
- Node.js 18+ (for frontend)
- Docker & Docker Compose (recommended for full-stack deployment)
- PostgreSQL 16+ (production) or SQLite (development, auto-detected)
- Redis 7+ (production rate limiting) or in-memory (development)

### 2. Installation

Clone the repository:
```bash
git clone https://github.com/biswal-prem-5677/secure-graphrag-intelligence-system.git
cd secure-graphrag-intelligence-system
```

Install backend dependencies:
```bash
pip install -r requirements.txt
```

Configure your environment:
```bash
cp .env.example .env
# Edit .env with your desired settings (or leave LLM_PROVIDER=mock for offline test mode)
```

### 3. Running with Docker Compose
**One-command local demo (PostgreSQL, Redis, Neo4j, Backend on `:8000`, Frontend on `:3000`):**
```bash
docker compose -f docker-compose.yml -f docker-compose.demo.yml up --build -d
```
Wait ~30 seconds for initialization, seed Neo4j (optional, falls back automatically to in-memory ATT&CK graph), and open [http://localhost:3000](http://localhost:3000) or query [http://localhost:8000/docs](http://localhost:8000/docs).

**Hardened production stack (database ports remain internal to the Docker network):**
```bash
docker compose up --build -d
```
Public exposed ports: `backend` (8000), `frontend` (3000); `postgres`, `redis`, and `neo4j` are reachable only from internal containers.

### 4. Running Locally

**Start the FastAPI Backend:**
```bash
cd backend
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```
Interactive Swagger docs will be available at [http://localhost:8000/docs](http://localhost:8000/docs).

**Start the Next.js Frontend:**
```bash
cd frontend
npm install
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) in your browser.

### 5. Seeding the Neo4j Threat Intelligence Graph
Populate Neo4j with the Official MITRE ATT&CK® Enterprise v20.1 STIX 2.1 bundle (1,827 entities and 20,957 relationships; see [`docs/DATA.md`](docs/DATA.md)):
```bash
# Locally:
python scripts/ingest_attack.py --neo4j

# Inside Docker:
docker compose exec backend python /app/scripts/ingest_attack.py --neo4j
```

---

## Live Demo & Investigation CLI

Run the interactive live investigation demonstration (requires zero configuration, runs offline with built-in MITRE ATT&CK STIX 2.1 knowledge base):

```bash
# Automated walkthrough of multi-hop investigations and anti-hallucination defense:
python scripts/demo_investigation.py

# Interactive investigation shell:
python scripts/demo_investigation.py --interactive
```

---

## Comparative Benchmark: Secure GraphRAG vs. BM25 & Dense Vector-RAG

Evaluates multi-hop retrieval and grounded reasoning across **220 programmatically generated tasks** derived directly from the Official MITRE ATT&CK® Enterprise v20.1 graph (`80` dev in `attack_v20_1_dev.jsonl`, `140` frozen held-out test in `attack_v20_1_test.jsonl`) spanning 2-hop, 3-hop, set-intersection, and unanswerable refusal probes.

All three systems operate under an **equal retrieval token budget** (`1200` tokens ≈ `4,800` chars) and share **one exact canonical matcher** and the **same empirical ClaimVerifier**:
- **Secure GraphRAG**: Directed multi-hop traversal over STIX 2.1 topology (`GraphRetriever`).
- **Plain BM25 Chunk RAG**: Okapi BM25 lexical retrieval packing chunks greedily up to the equal `1200`-token budget.
- **Dense Vector-RAG**: Uses `sentence-transformers/all-MiniLM-L6-v2` neural embeddings when available, or `tfidf-lsa-128d-offline` (128-dim TruncatedSVD over TF-IDF n-grams) in CPU-only offline runs; the exact model name is recorded in every run config.

```bash
# Offline structural & pipeline check (mock LLM, zero API keys needed):
python evaluation/runners/run_vector_baseline.py --split test --provider mock

# Live foundation-model comparison (requires provider API key or local Ollama):
python evaluation/runners/run_vector_baseline.py --split test --provider gemini
# Sync README benchmark table from canonical JSON output:
python scripts/sync_readme_metrics.py

# Generate and export >=100 real-LLM free-text claims for ClaimVerifier & human audit:
python evaluation/runners/run_real_llm_verifier_eval.py --provider gemini --count 120
```

Outputs are isolated per run under `evaluation/results/runs/<run_id>/` and summarized in [`evaluation/results/baseline_comparison.md`](evaluation/results/baseline_comparison.md). Detailed scoring definitions are available in [`docs/METRICS.md`](docs/METRICS.md).

<!-- BENCHMARK_TABLE_START -->
> Auto-generated from [`evaluation/results/baseline_comparison.json`](evaluation/results/baseline_comparison.json) | Dataset: `evaluation/datasets/attack_v20_1_test.jsonl` (140 held-out tasks, `sha256:fcba70d00bfdab3d`) | Graph: MITRE ATT&CK® Enterprise v20.1 (1827 nodes, 20957 edges) | Mode: `DETERMINISTIC_MOCK_PIPELINE_CHECK` | Dense: `tfidf-lsa-128d-offline` | Budget: `1200` tokens

> [!NOTE]
> **Mock Pipeline Check (`is_real_llm_benchmark: false`)**: This local run used `LLM_PROVIDER=mock` under equal retrieval budgets (`1200` tokens). Retrieval Recall measures structural graph traversal vs chunk retrieval; faithfulness and task completion here verify mock wiring and are **not** real-LLM claims. Run `python evaluation/runners/run_vector_baseline.py --split test --provider gemini` (or `groq`/`openai`/`ollama`) with an API key for live foundation-model comparison.

| Canonical Metric | Secure GraphRAG | Plain BM25 Chunk RAG | Dense Vector-RAG (`tfidf-lsa-128d-offline`) |
| :--- | :---: | :---: | :---: |
| **Retrieval Recall@K (95% CI)** | **98.2%** [97.0–99.1%] | 19.9% [14.5–26.0%] | 4.6% [2.7–6.7%] |
| **2-Hop Recall (`Actor → SW → Tech`)** | **96.5%** | 11.6% | 4.6% |
| **3-Hop Recall (`Actor → SW → Tech ← Mit`)** | **98.9%** | 1.3% | 0.0% |
| **Set Intersection Recall** | **100.0%** | 72.3% | 13.7% |
| **Task Completion Rate (Mock Pipeline Check)** | 100.0% | 13.7% | 2.6% |
| **Generation Faithfulness (Mock Pipeline Check)** | 0.99 | 0.92 | 0.93 |
| **Refusal F1 (Ungrounded Queries)** | **0.93** | 0.00 | 0.00 |
| **Latency P95** | 396.3 ms | 232.9 ms | 19.8 ms |
<!-- BENCHMARK_TABLE_END -->

---

## Evaluation Suite

Run the automated evaluation benchmark:
```bash
python evaluation/runners/run_full_eval.py
```

| Canonical Metric | Code Identifier | Target | Scope |
|---|---|---|---|
| **Retrieval Recall@K** | `retrieval_recall_at_k` | $\ge 85\%$ | Entity & path recovery accuracy |
| **Generation Faithfulness** | `generation_faithfulness` | $\ge 90\%$ | Claims supported by graph context (answered queries) |
| **Hallucination Rate** | `hallucination_rate` | $\le 10\%$ | Claims unsupported by evidence ($1.0 - \text{faithfulness}$) |
| **Refusal F1 Score** | `refusal_f1` | $\ge 92\%$ | Accuracy on unanswerable/adversarial queries |
| **Confidence Calibration** | `calibration_error_brier` | $< 0.15$ | Brier calibration score vs correctness |
| **Latency P95** | `latency_p95_ms` | $< 2500\text{ms}$ | 95th percentile response time under load |
| **Cost Per Query** | `cost_per_query_usd` | $< \$0.005$ | Average inference expenditure per query |

---

## Test Suite

Execute the local unit, security, scale/concurrency, and API integration test suite (`155` tests passing offline; `157` collected total including `2` live-stack Neo4j/Redis tests run in CI):
```bash
pytest backend/tests/ --ignore=backend/tests/integration/test_live_stack.py -v
```
When running against live Neo4j + Redis services (`docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d`):
```bash
RUN_LIVE_STACK_TESTS=true pytest backend/tests/ -v
```

Run load and performance tests using Locust:
```bash
locust -f load_tests/locustfile.py --headless -u 20 -r 5 -t 1m --host http://localhost:8000
```

---

## Health & Probes

| Endpoint | Type | Description |
|---|---|---|
| `GET /health` | Liveness | Verifies service responsiveness (returns status, version, LLM provider, Neo4j state) |
| `GET /ready` | Readiness | Verifies database (PostgreSQL/SQLite), Neo4j, Redis, and cache connectivity |
| `GET /metrics` | Observability | Prometheus-compatible performance, request count, latency percentiles, and cache metrics |

---

## Documentation Links

- [REST API Reference](docs/API.md)
- [System Architecture & Design](docs/ARCHITECTURE.md)
- [Data Sources & ATT&CK Provenance](docs/DATA.md)
- [Metrics Specification & Evaluation Standards](docs/METRICS.md)
- [System Limitations & Known Boundaries](docs/LIMITATIONS.md)
- [Evaluation & Benchmark Methodology](docs/EVALUATION.md)
- [Security Policy & Vulnerability Reporting](SECURITY.md)
- [Changelog](CHANGELOG.md)

---

## License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) and [`NOTICE.md`](NOTICE.md) for full licensing terms and upstream software attributions.
