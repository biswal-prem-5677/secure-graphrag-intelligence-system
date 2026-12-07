"""
ContextBuilder: Formats graph nodes, paths, and evidence records into prompt context with strict trust boundaries.
Allocates balanced character budgets across Entities, Relationship Paths, and Evidence Records so
high-fanout node lists never starve relationship paths or primary citations.
"""
from __future__ import annotations

from typing import List
from app.schemas.schemas import EvidenceRecord, GraphData, RelationshipStep
from app.security.validation import sanitize_graph_content


class ContextBuilder:
    """Constructs prompt context with strict trust boundaries and explicit markdown formatting."""

    def build_context(
        self,
        graph_data: GraphData,
        relationship_paths: List[RelationshipStep],
        evidence_records: List[EvidenceRecord],
        max_token_budget: int = 1500,
    ) -> str:
        if not graph_data.nodes and not relationship_paths:
            return "NO RELEVANT KNOWLEDGE GRAPH SUBGRAPH FOUND."

        max_chars = max(200, max_token_budget * 4)
        node_budget = int(max_chars * 0.28)
        path_budget = int(max_chars * 0.44)
        ev_budget = max_chars - node_budget - path_budget
        truncated = False

        sections: List[str] = []

        # Section 1: Discovered Entities (bounded share so paths & evidence always fit)
        entity_lines = ["### DISCOVERED ENTITIES IN KNOWLEDGE BASE:"]
        used = len(entity_lines[0])
        for idx, node in enumerate(graph_data.nodes):
            clean_name = sanitize_graph_content(node.name)
            line = f"- **{clean_name}** [{node.label}] `(ID: {node.id})`"
            if used + len(line) + 1 > node_budget and idx > 0:
                entity_lines.append(f"... ({len(graph_data.nodes) - idx} more entities omitted)")
                truncated = True
                break
            entity_lines.append(line)
            used += len(line) + 1
        sections.append("\n".join(entity_lines))

        # Section 2: Verified Relationship Paths
        if relationship_paths:
            path_lines = ["\n### VERIFIED RELATIONSHIP PATHS:"]
            used = len(path_lines[0])
            for idx, step in enumerate(relationship_paths):
                clean_src = sanitize_graph_content(step.source)
                clean_rel = sanitize_graph_content(step.relation)
                clean_tgt = sanitize_graph_content(step.target)
                line = f"- ({clean_src}) --[{clean_rel}]--> ({clean_tgt})"
                if used + len(line) + 1 > path_budget and idx > 0:
                    path_lines.append(f"... ({len(relationship_paths) - idx} more paths omitted)")
                    truncated = True
                    break
                path_lines.append(line)
                used += len(line) + 1
            sections.append("\n".join(path_lines))

        # Section 3: Primary Evidence & Reports
        if evidence_records:
            evidence_lines = ["\n### CORROBORATING EVIDENCE & REPORTS:"]
            used = len(evidence_lines[0])
            summary_cap = min(220, max(80, ev_budget // 3))
            for idx, ev in enumerate(evidence_records):
                clean_title = sanitize_graph_content(ev.title)
                clean_summary = sanitize_graph_content(ev.summary)
                if len(clean_summary) > summary_cap:
                    clean_summary = clean_summary[:summary_cap].rstrip() + "..."
                line = f"- **[{ev.source_id}]** `{clean_title}` (Confidence: {ev.confidence:.2f}) -> {clean_summary}"
                if used + len(line) + 1 > ev_budget and idx > 0:
                    evidence_lines.append(f"... ({len(evidence_records) - idx} more records omitted)")
                    truncated = True
                    break
                evidence_lines.append(line)
                used += len(line) + 1
            sections.append("\n".join(evidence_lines))

        full_context = "\n".join(sections)
        suffix = "\n... [Context truncated to fit token budget]"

        if len(full_context) > max_chars:
            full_context = full_context[:max_chars] + suffix
        elif truncated:
            full_context = full_context + suffix

        return full_context


context_builder = ContextBuilder()
