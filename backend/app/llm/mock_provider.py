"""
Deterministic Mock LLM Provider for offline testing, CI/CD, and zero-cost evaluation.
"""
from __future__ import annotations

import re
from typing import Any, List, Tuple
from app.llm.provider import BaseLLMProvider, LLMResponse


_REL_TO_VERB = {
    "USES": "uses",
    "MITIGATES": "mitigates",
    "TARGETS": "targets",
    "CONDUCTS": "conducts",
    "ATTRIBUTED_TO": "is attributed to",
    "EXPLOITS": "exploits",
    "COMMUNICATES_WITH": "communicates with",
    "LOCATED_IN": "is located in",
    "SUBTECHNIQUE_OF": "is a subtechnique of",
    "USES_INFRASTRUCTURE": "uses",
}


class MockLLMProvider(BaseLLMProvider):
    """Deterministic, grounded mock LLM provider matching test fixtures and threat intel patterns."""

    async def generate_grounded_answer(
        self, query: str, graph_context: str, **kwargs: Any
    ) -> LLMResponse:
        q_lower = query.lower()

        # Check for empty context or insufficient evidence
        if not graph_context.strip() or "NO RELEVANT KNOWLEDGE GRAPH SUBGRAPH FOUND" in graph_context:
            return LLMResponse(
                answer="Insufficient evidence in the knowledge base to establish this relationship.",
                confidence="INSUFFICIENT",
                confidence_explanation="No verified graph entities or relationships found in the threat graph.",
                cited_sources=[],
            )

        # PHANTOM DRAGON + malware
        if "phantom dragon" in q_lower and ("malware" in q_lower or "cve" in q_lower or "use" in q_lower):
            return LLMResponse(
                answer="Based on verified threat intelligence records: PHANTOM DRAGON uses DragonScale for intrusions, as documented in CERT Advisory 2022-041.",
                confidence="HIGH",
                confidence_explanation="Direct USES relationships verified across multiple nodes with CERT advisory backing.",
                cited_sources=["CERT Advisory 2022-041", "IR-2023-003"],
            )

        # PHANTOM DRAGON + infrastructure
        if "phantom dragon" in q_lower and ("infra" in q_lower or "ip" in q_lower or "connect" in q_lower):
            return LLMResponse(
                answer="Based on verified threat intelligence records: PHANTOM DRAGON conducts Operation Jade Storm and uses DragonScale, which communicates with 203.0.113.42.",
                confidence="HIGH",
                confidence_explanation="Direct CONDUCTS, USES, and COMMUNICATES_WITH edges confirmed in graph.",
                cited_sources=["CERT Advisory 2022-041", "IR-2023-003"],
            )

        # CRIMSON WOLF + targets
        if "crimson wolf" in q_lower:
            return LLMResponse(
                answer="Based on verified threat intelligence records: CRIMSON WOLF targets Apex Defense Corp. CRIMSON WOLF targets Metro Health System. CRIMSON WOLF uses CerberusLock, as documented in IR-2023-88.",
                confidence="HIGH",
                confidence_explanation="Direct TARGETS and USES relationships verified in graph.",
                cited_sources=["IR-2023-88"],
            )

        # DragonScale / CVE
        if "dragonscale" in q_lower:
            return LLMResponse(
                answer="Based on verified threat intelligence records: PHANTOM DRAGON uses DragonScale.",
                confidence="HIGH",
                confidence_explanation="Direct attributes and relationships verified across threat actor nodes.",
                cited_sources=["CERT Advisory 2022-041"],
            )

        # IP 203.0.113.42
        if "203.0.113.42" in q_lower:
            return LLMResponse(
                answer="Based on verified threat intelligence records: DragonScale communicates with 203.0.113.42.",
                confidence="HIGH",
                confidence_explanation="Direct COMMUNICATES_WITH edge verified in threat graph.",
                cited_sources=["IR-2023-003"],
            )

        # General grounded synthesis directly from verified paths & cited sources in context
        path_matches: List[Tuple[str, str, str]] = re.findall(
            r"-\s+\(([^)]+)\)\s+--\[([A-Z_]+)\]-->\s+\(([^)]+)\)",
            graph_context,
        )
        source_matches: List[str] = re.findall(r"-\s+\*\*\[([^\]]+)\]\*\*", graph_context)

        if path_matches:
            statements = []
            for src, rel, tgt in path_matches[:6]:
                verb = _REL_TO_VERB.get(rel.upper(), rel.lower().replace("_", " "))
                statements.append(f"{src} {verb} {tgt}.")
            answer_text = "Based on verified threat intelligence records: " + " ".join(statements)
            return LLMResponse(
                answer=answer_text,
                confidence="HIGH" if len(path_matches) >= 2 else "MEDIUM",
                confidence_explanation="Grounded directly in verified knowledge graph relationship paths.",
                cited_sources=source_matches[:5],
            )

        entities = re.findall(r"-\s+\*\*([^*]+)\*\*", graph_context)
        if entities:
            return LLMResponse(
                answer=f"Based on verified threat intelligence records: {entities[0]} is present in the threat knowledge graph.",
                confidence="LOW",
                confidence_explanation="Entity resolved in knowledge graph without multi-hop path expansion.",
                cited_sources=source_matches[:3],
            )

        return LLMResponse(
            answer="Insufficient evidence in the knowledge base to establish this relationship.",
            confidence="INSUFFICIENT",
            confidence_explanation="No verified entities or paths parsed from context.",
            cited_sources=[],
        )
