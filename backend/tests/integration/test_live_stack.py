"""
Live Infrastructure Stack Integration Tests (Neo4j + PostgreSQL + Redis).
Runs against real containers in CI (REQUIRE_LIVE_STACK=true); skips cleanly offline locally.
"""
import os
import pytest

REQUIRE_LIVE = os.environ.get("REQUIRE_LIVE_STACK", "").lower() == "true"


def _skip_or_fail(reason: str) -> None:
    if REQUIRE_LIVE:
        pytest.fail(f"Live stack required in CI but unavailable: {reason}")
    pytest.skip(reason)


@pytest.mark.asyncio
async def test_live_neo4j_cypher_traversal():
    """Verify real parameterized multi-hop Cypher traversal against a live Neo4j container."""
    from app.graph.client import neo4j_client
    from app.retrieval.graph_retriever import GraphRetriever

    ok = await neo4j_client.connect()
    if not ok or not await neo4j_client.is_healthy():
        _skip_or_fail("Neo4j not reachable at configured NEO4J_URI")

    # Seed minimal linked ATT&CK subgraph directly via parameterized Cypher MERGE
    seed_cypher = """
    MERGE (a:ThreatActor {id: 'G0007', name: 'APT28', attack_id: 'G0007'})
    MERGE (m:Malware {id: 'S0154', name: 'Cobalt Strike', attack_id: 'S0154'})
    MERGE (t:Technique {id: 'T1055', name: 'Process Injection', attack_id: 'T1055'})
    MERGE (a)-[:USES {source_id: 'MITRE-REL-G0007-S0154', confidence: 0.95}]->(m)
    MERGE (m)-[:USES {source_id: 'MITRE-REL-S0154-T1055', confidence: 0.95}]->(t)
    """
    await neo4j_client.execute_write(seed_cypher, {})

    retriever = GraphRetriever()
    result = await retriever.retrieve_subgraph(
        entity_names=["APT28"],
        max_depth=2,
        intended_rels=["USES"],
        max_paths=20,
    )
    node_ids = {n.id for n in result.graph_data.nodes}
    assert "G0007" in node_ids
    assert "S0154" in node_ids
    assert "T1055" in node_ids
    assert any(p.source == "APT28" and p.target == "Cobalt Strike" for p in result.relationship_paths)
    assert any(p.source == "Cobalt Strike" and p.target == "Process Injection" for p in result.relationship_paths)


def test_live_redis_rate_limiter():
    """Verify Redis-backed sliding-window RateLimiter when REDIS_URL points to live Redis."""
    redis_url = os.environ.get("REDIS_URL", "")
    if not redis_url:
        _skip_or_fail("REDIS_URL not configured")

    import redis as redis_lib
    try:
        r = redis_lib.from_url(redis_url)
        r.ping()
    except Exception as e:
        _skip_or_fail(f"Redis unreachable: {e}")

    from app.security.rate_limiter import RateLimiter
    limiter = RateLimiter(max_requests=3, window_seconds=30)
    key = "live-ci-smoke-key"
    assert limiter.is_allowed(key) is True
    assert limiter.is_allowed(key) is True
    assert limiter.is_allowed(key) is True
    assert limiter.is_allowed(key) is False
