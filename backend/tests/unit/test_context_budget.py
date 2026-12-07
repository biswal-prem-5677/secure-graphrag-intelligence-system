import pytest
from app.retrieval.context_builder import context_builder
from app.schemas.schemas import EvidenceRecord, GraphData, GraphNode, RelationshipStep


def test_context_budget_enforcement():
    nodes = [GraphNode(id=f"node-{i}", name=f"Node {i}", label="Entity") for i in range(100)]
    graph = GraphData(nodes=nodes, edges=[])
    paths = [RelationshipStep(source=f"Node {i}", relation="CONNECTS", target=f"Node {i+1}") for i in range(50)]
    evidence = [
        EvidenceRecord(
            source_id=f"EV-{i}",
            title=f"Report {i}",
            source_type="Advisory",
            confidence=0.9,
            summary="Extensive threat intelligence description text " * 10,
        )
        for i in range(20)
    ]

    # Enforce tight budget of 200 tokens (~800 chars)
    ctx = context_builder.build_context(graph, paths, evidence, max_token_budget=200)
    assert len(ctx) <= 1000
    assert "... [Context truncated to fit token budget]" in ctx


def test_context_builder_balanced_sections_preserve_paths_and_evidence():
    """Large entity counts must not starve relationship paths or evidence citations from the prompt."""
    nodes = [GraphNode(id=f"T{1000+i}", name=f"Technique AlphaBravoCharlie {i}", label="Technique") for i in range(250)]
    graph = GraphData(nodes=nodes, edges=[])
    paths = [RelationshipStep(source="APT28", relation="USES", target="Mimikatz")]
    evidence = [
        EvidenceRecord(
            source_id="MITRE-REL-G0007-S0002",
            title="MITRE ATT&CK G0007 -> S0002",
            source_type="MITRE STIX Relationship",
            confidence=0.95,
            summary="APT28 uses Mimikatz during credential access operations.",
        )
    ]

    ctx = context_builder.build_context(graph, paths, evidence, max_token_budget=1500)
    assert "### DISCOVERED ENTITIES IN KNOWLEDGE BASE:" in ctx
    assert "### VERIFIED RELATIONSHIP PATHS:" in ctx
    assert "(APT28) --[USES]--> (Mimikatz)" in ctx
    assert "### CORROBORATING EVIDENCE & REPORTS:" in ctx
    assert "MITRE-REL-G0007-S0002" in ctx
