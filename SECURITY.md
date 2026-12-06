# Security Policy

## Supported Versions

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `1.7.x` | :white_check_mark: | Current `main` branch (audit-remediated GraphRAG & ClaimVerifier v2) |
| `1.3.x – 1.6.x` | :warning: | Superseded by `1.7.x` security and verification updates |
| `< 1.3.0` | :x: | End of support |

## Security Architecture Summary

- **Input & Query Boundary**: `validate_query_input()` enforces length bounds and screens for XSS, path traversal, SQL injection, Cypher injection, and prompt-injection signatures.
- **Prompt Context Isolation**: Retrieved graph data is scrubbed via `sanitize_graph_content()` and wrapped inside `<untrusted_context>...</untrusted_context>` delimiters (`backend/app/llm/prompts.py`).
- **Output & Anti-Hallucination Guardrails**: `ClaimVerifier` v2 validates claims against retrieved graph topology and primary evidence (`backend/app/evaluation/claim_verifier.py`), and `sanitize_for_display()` escapes HTML entities.
- **Tenant & Auth Controls**: HS256 JWT authentication, bcrypt password hashing, server-side `user_id` scoping against IDOR, explicit admin CLI onboarding (`backend/app/cli.py`), and Redis sliding-window rate limiting.
- **Dependency Hygiene**: Upstream dependency advisories reported by Dependabot are tracked in [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) under *Security, Identity & Upstream Dependency Scope*.

## Reporting a Vulnerability

If you discover a security vulnerability in this repository:

1. **Do not open a public GitHub issue** for undisclosed vulnerabilities.
2. Use GitHub **Private Vulnerability Reporting** on the repository's *Security* tab (`biswal-prem-5677/secure-graphrag-intelligence-system`).
3. Include steps to reproduce, affected files/endpoints, and potential impact.
4. Initial acknowledgment is targeted within 72 hours, followed by remediation verification via CI regression tests.
