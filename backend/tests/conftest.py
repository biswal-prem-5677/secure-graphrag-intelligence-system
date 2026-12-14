import os
import sys
from pathlib import Path
import pytest

tests_dir = Path(__file__).resolve().parent
backend_dir = tests_dir.parent
proj_root = backend_dir.parent

if str(proj_root) not in sys.path:
    sys.path.insert(0, str(proj_root))

if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

app_dir = str(backend_dir / "app")
if app_dir in sys.path:
    sys.path.remove(app_dir)

os.environ["ENVIRONMENT"] = "testing"
os.environ["LLM_PROVIDER"] = "mock"
os.environ["JWT_SECRET_KEY"] = "test-jwt-secret-key-at-least-32-chars-long"
os.environ["DEFAULT_ADMIN_PASSWORD"] = "SecureAdmin2024!"
os.environ["DEFAULT_USER_PASSWORD"] = "SecureAnalyst2024!"
os.environ["NEO4J_URI"] = "bolt://localhost:7687"
os.environ["NEO4J_USER"] = "neo4j"
os.environ["NEO4J_PASSWORD"] = "graphrag_secure_2024"
os.environ["MAX_CONTEXT_TOKENS"] = "2000"
os.environ["DATABASE_URL"] = "sqlite:///./data/test_secure_graphrag.db"
os.environ["SEED_DEFAULT_USERS"] = "true"

# Precompute bcrypt hashes ONCE at test-session import instead of 15x per test (~95% speedup)
from app.security.auth import hash_password as _hash_pw

_CACHED_ADMIN_HASH = _hash_pw(os.environ["DEFAULT_ADMIN_PASSWORD"])
_CACHED_ANALYST_HASH = _hash_pw(os.environ["DEFAULT_USER_PASSWORD"])
_CACHED_UNIT_HASH = _hash_pw("TestPass123!")

_UNIT_TEST_USERS = [
    "billing_analyst",
    "analyst_prod",
    "analyst_1",
    "analyst_2",
    "analyst_fb",
    "user_a",
    "user_b",
    "analyst_concise",
    "user_gdpr",
    "user_test",
    "user_1",
    "user_2",
    "user_x",
]


@pytest.fixture(autouse=True)
def reset_test_state():
    """Clear query cache, reset database tables, and re-seed default test users quickly."""
    try:
        from app.cache.cache import query_cache
        query_cache.clear()
    except Exception:
        pass

    try:
        from app.db.database import SessionLocal, init_db
        from app.db.models import (
            DBFeedback,
            DBProfile,
            DBSavedInvestigation,
            DBSessionContext,
            DBSubscription,
            DBUser,
            DBUserMemory,
            DBUserUsage,
        )

        init_db()
        db = SessionLocal()
        try:
            db.query(DBFeedback).delete()
            db.query(DBSavedInvestigation).delete()
            db.query(DBSessionContext).delete()
            db.query(DBUserMemory).delete()
            db.query(DBUserUsage).delete()
            db.query(DBSubscription).delete()
            db.query(DBProfile).delete()
            db.query(DBUser).delete()
            db.add(DBUser(id="seed-admin-uuid", username="admin", role="admin", hashed_password=_CACHED_ADMIN_HASH, disabled=False))
            db.add(DBUser(id="seed-analyst-uuid", username="analyst", role="analyst", hashed_password=_CACHED_ANALYST_HASH, disabled=False))
            for uname in _UNIT_TEST_USERS:
                db.add(
                    DBUser(
                        id=f"test-uuid-{uname}",
                        username=uname,
                        role="analyst",
                        hashed_password=_CACHED_UNIT_HASH,
                        email=f"{uname}@test.local",
                        disabled=False,
                    )
                )
            db.commit()
        finally:
            db.close()
    except Exception:
        pass

    yield

    try:
        from app.cache.cache import query_cache
        query_cache.clear()
    except Exception:
        pass
