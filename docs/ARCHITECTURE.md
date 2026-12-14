# System Architecture & Design

## Overview

The **Secure GraphRAG Knowledge Intelligence System** implements a hybrid Graph-Augmented Generation pipeline tailored for cybersecurity threat intelligence. Unlike chunk-only vector retrieval, GraphRAG traverses structured directed relationships across MITRE ATT&CK® Enterprise v20.1 STIX 2.1 topologies (`ThreatActor -> Malware/Tool -> Technique <- Mitigation`, `Campaign -> ATTRIBUTED_TO -> ThreatActor`) and verifies every generated assertion against the retrieved subgraph and provenance records.

---

## Key Subsystems

### 1. Official STIX 2.1 Ingestion & Graph Schema
- **Canonical Data Pipeline (`scripts/ingest_attack.py`)**: Downloads, SHA-256 verifies (`539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`), filters out revoked/deprecated STIX objects, and compiles the official MITRE ATT&CK® Enterprise v20.1 bundle into [`backend/app/graph/attack_enterprise_v20_1.json.gz`](../backend/app/graph/attack_enterprise_v20_1.json.gz) (**1,827** active entities, **20,957** directed relationships, **22,299** provenance evidence records).
- **Schema Entities & Relations**: Maps STIX 2.1 objects onto `ThreatActor`, `Malware`, `Tool`, `Technique`, `Mitigation`, and `Campaign` connected by typed directed relations (`USES`, `MITIGATES`, `SUBTECHNIQUE_OF`, `ATTRIBUTED_TO`).
- **Dual Execution Driver (`GraphRetriever`)**: Executes parameterized Cypher queries with full-text search indexes against Neo4j in production, and caches an indexed **NetworkX `MultiDiGraph`** in memory (loaded once per process, zero per-query disk I/O) when Neo4j is offline.
- **Test Fixture Isolation**: Legacy synthetic test entities (`PHANTOM DRAGON`, `CRIMSON WOLF`, etc. in `TEST_FIXTURE_GRAPH_DATA`) are strictly isolated to `ENVIRONMENT=testing` or `INCLUDE_TEST_FIXTURE=true` and excluded from production and benchmark runs.

### 2. Query Analyzer & Entity Resolution
- **Vocabulary & Pattern Extraction (`backend/app/retrieval/query_analyzer.py`)**: Builds chunked compiled regex alternations over canonical ATT&CK entity names and aliases at startup (excluding generic single nouns such as `tool`, `malware`, `system`, `server` to reduce false positives), paired with ATT&CK ID extraction (`T1xxx`, `G0xxx`, `S0xxx`, `M1xxx`, `C0xxx`), CVE extraction, and intent relation inference (`intended_relationships`, `max_hops`).
- **Scored Entity Resolution (`GraphRetriever.resolve_entities_scored`)**:
  - **Live Neo4j**: Queries the `entityFulltext` full-text index (`db.index.fulltext.queryNodes`) with fallback to parameterized `CONTAINS` property matching.
  - **Offline Index**: Ranks exact ID/name matches (`1.0`), alias matches (`0.95`), substring matches (`0.85`), and `difflib.SequenceMatcher` fuzzy matches (`>= 0.78`) into `ScoredEntityCandidate`.

### 3. Bounded Multi-Hop Subgraph Retrieval & Context Building
- **Parameterized Cypher & Directed BFS (`GraphRetriever.retrieve_subgraph`)**:
  - Traverses bounded variable-length paths (`1..depth`, capped at `depth <= 4`) filtered by `intended_rels`, ordered by hop length and minimum edge confidence, up to `max_paths` (default `250`).
  - Prioritizes exact entity/alias resolution (preventing substring seed pollution), interleaves narrower target seeds ahead of broad threat actors, and enforces a per-node **hub-degree cap** (`hub_degree_cap=60`, preserving incoming `MITIGATES`/`ATTRIBUTED_TO` edges where requested) to prevent high-degree hubs (`Cobalt Strike`, `T1059`) from flooding context with unrelated branches.
- **Context Budget Guard**: Assembles ranked paths and cited `EvidenceRecord` snippets (top 30 confidence-ranked records) inside strict token/context limits before prompt construction.

### 4. Resilient Multi-Provider LLM Engine & Prompt Security
- **Abstract `BaseLLMProvider` & Routing (`backend/app/llm/factory.py`)**: Plug-and-play providers ordered `Ollama (local) -> Gemini -> Groq -> OpenAI`, protected by per-provider circuit breakers.
- **Explicit Failure & Anti-Deception**: If all configured external providers fail or time out in production, the pipeline explicitly returns `OperationalState.LLM_PROVIDER_ERROR` (HTTP 503) rather than silently returning canned mock answers. `MockLLMProvider` runs strictly when `LLM_PROVIDER=mock`.
- **Untrusted Context Boundaries (`backend/app/llm/prompts.py`)**:
  - All retrieved graph paths and evidence text are wrapped inside `<untrusted_context>...</untrusted_context>` XML delimiters.
  - Graph properties are scrubbed via `sanitize_graph_content()` before prompt assembly to neutralize control characters and embedded prompt-injection phrases.
  - Input validation (`validate_query_input()`) blocks XSS, SQL injection, Cypher injection, path traversal, and direct prompt-injection payloads at the API boundary.

### 5. Claim Verifier v2 & Dev-Fitted Confidence Engine
- **Claim Verifier v2 (`backend/app/evaluation/claim_verifier.py`)**:
  - Decomposes answers into sentence-level atomic claims and supports explicit `StructuredClaim(subject, relation, object, evidence_id, negated)` triples.
  - Enforces: (1) strict entity existence against canonical graph entities and cited evidence (unknown proper nouns fail by default), (2) verbatim year and CVE corroboration, (3) negation contradiction checks (`NEGATION_PATTERN`), (4) verb-to-relation family alignment (`VERB_TO_RELATION`), and (5) directed edge orientation checks (detecting direction reversals).
  - Separates explicit refusals (`is_refusal=True`) from answered faithfulness so refusals never inflate faithfulness metrics.
- **Dev-Fitted Logistic Confidence (`backend/app/evaluation/confidence.py`, `scripts/fit_confidence.py`)**:
  - `ConfidenceScorer.score_continuous()` loads `LogisticRegression` weights fitted on the 60-claim dev split (`backend/app/evaluation/confidence_weights.json`) to compute continuous probabilities $p \in [0, 1]$ from verifier faithfulness, normalized path density, evidence provenance confidence, node density, and entity coverage, mapping to `HIGH`, `MEDIUM`, `LOW`, and `INSUFFICIENT` operational levels.

### 6. Persistent Relational Data Layer, Session Security & Multi-User Isolation
- **Database & ORM**: PostgreSQL 16 in production / SQLite in local dev and CI (`DATABASE_URL`), accessed via SQLAlchemy 2.0 across 9 relational tables (`users`, `profiles`, `user_memories`, `session_contexts`, `saved_investigations`, `query_history`, `user_usage`, `subscriptions`, `feedbacks`).
- **Repository, Quota & Anti-IDOR (`backend/app/db/repository.py`, `backend/app/models/usage.py`)**: Server-side `user_id` scoping on all queries, composite `(user_id, session_id)` uniqueness, atomic conditional usage quota increments keyed by verified `DBUser.role == "admin"` or `PlanTier.enterprise` (no name-based exemptions).
- **Auth, Cookies & Proxy-Safe Rate Limiting**: `PyJWT` (`HS256`) session tokens issued in `httpOnly`, `SameSite=Lax` cookies (never stored in browser `localStorage`), `RESERVED_USERNAMES` validation, invite-code / closed-production registration controls (`ALLOW_PUBLIC_REGISTRATION`, `REGISTRATION_INVITE_CODE`), explicit admin onboarding via `backend/app/cli.py`, and sliding-window Redis rate limiting that parses `X-Forwarded-For` strictly from `TRUSTED_PROXY_IPS`.

### 7. Attack Surface Hardening & CI Quality Gate
- **HTTP & Supply-Chain Hardening**: `RequestBodyLimitMiddleware` (10 MB ceiling / HTTP 413), production gating of `/docs` and `/redoc`, explicit CORS whitelists, OWASP response headers, `sanitize_for_display()` HTML escaping, internal-only DB ports in production `docker-compose.yml` (with opt-in `docker-compose.demo.yml` overlay for local demos), and CodeQL static analysis (`.github/workflows/codeql.yml`).
- **CI Quality Gate (`.github/workflows/ci.yml`)**: Runs Ruff linting (`lint`), the pytest suite across Python `3.11`–`3.13` with a `>= 70%` coverage floor and minimum collected test gate (`>= 100`), a live service-container job (`Neo4j 5.20`, `PostgreSQL 16`, `Redis 7`) executing `backend/tests/integration/test_live_stack.py` (live Cypher multi-hop traversal + ingest smoke test), `evaluation/runners/run_verifier_calibration_eval.py`, hard-fail `gitleaks`, `pip-audit`, `npm audit --audit-level=high`, and `npm run build` / `npx tsc --noEmit`.

---

## Deployment Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                        Docker Compose Deployment                        │
│                                                                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌─────────────┐ │
│  │  PostgreSQL  │  │    Redis     │  │    Neo4j     │  │   FastAPI   │ │
│  │ (Relational  │  │ (Distributed │  │ (ATT&CK STIX │  │   Backend   │ │
│  │  Multi-User) │  │ Rate Limiter)│  │ Graph Engine)│  │  (Port 8000) │ │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └──────┬──────┘ │
│         │                 │                 │                 │        │
│         └─────────────────┴────────┬────────┴─────────────────┘        │
│                                    │ Internal Network                  │
│                                    v                                   │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │                 Next.js Frontend (Port 3000)                     │  │
│  │           Light-Themed Web Console & Telemetry Dashboards        │  │
│  └──────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────┘
```
