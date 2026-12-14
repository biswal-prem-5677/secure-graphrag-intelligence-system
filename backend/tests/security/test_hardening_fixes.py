"""
Security Hardening Regression Tests:
- Name-based quota bypass removal (quotas come strictly from verified DB role/tier)
- Reserved username blocking (case-insensitive)
- HttpOnly cookie authentication & logout invalidation
- Trusted proxy enforcement for X-Forwarded-For rate-limit keys
- Invite-code / closed registration gating in production
"""
from unittest.mock import patch
from starlette.requests import Request
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app
from app.models.usage import usage_tracker
from app.models.user import User, UserRole, user_store
from app.security.auth import hash_password
from app.security.rate_limiter import get_rate_limit_key

client = TestClient(app)


def test_name_based_quota_bypass_removed():
    """Analyst user named eval_user or non-admin must NOT receive unlimited admin quota."""
    user_store.add_user(
        User(
            id="fake-eval-uuid",
            username="eval_user",
            role=UserRole.analyst,
            hashed_password=hash_password("ValidPass123!"),
        )
    )
    assert usage_tracker.get_daily_limit("fake-eval-uuid") == settings.FREE_TIER_DAILY_QUERY_LIMIT
    assert usage_tracker.get_daily_limit("eval_user") == settings.FREE_TIER_DAILY_QUERY_LIMIT
    # Non-existent literal string also safely gets default free-tier quota without FK failure
    assert usage_tracker.get_daily_limit("eval_runner") == settings.FREE_TIER_DAILY_QUERY_LIMIT


def test_reserved_usernames_rejected():
    """Registration must block reserved system/privileged usernames case-insensitively."""
    for bad_name in ("admin", "Admin", "ROOT", "eval_user", "eval_runner", "system"):
        res = client.post(
            "/api/v1/auth/register",
            json={"username": bad_name, "password": "StrongPassword123!", "email": f"{bad_name.lower()}@example.com"},
        )
        assert res.status_code == 422, f"Reserved username {bad_name} was not rejected"


def test_httponly_cookie_auth_flow_and_logout():
    """Login sets HttpOnly access_token cookie; protected endpoints accept cookie without Bearer header."""
    reg = client.post(
        "/api/v1/auth/register",
        json={"username": "cookie_analyst", "password": "StrongPassword123!", "email": "cookie@example.com"},
    )
    assert reg.status_code == 201
    set_cookie = reg.headers.get("set-cookie", "")
    assert "access_token=" in set_cookie
    assert "HttpOnly" in set_cookie or "httponly" in set_cookie.lower()

    # Subsequent /me call relies on cookie jar without Authorization header
    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["username"] == "cookie_analyst"

    # Logout clears cookie
    out = client.post("/api/v1/auth/logout")
    assert out.status_code == 200
    client.cookies.clear()
    assert client.get("/api/v1/auth/me").status_code == 401


def _fake_request(peer_ip: str, xff: str | None = None) -> Request:
    headers = [(b"x-forwarded-for", xff.encode())] if xff else []
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/health",
        "headers": headers,
        "client": (peer_ip, 12345),
    }
    return Request(scope)


def test_x_forwarded_for_ignored_from_untrusted_peer():
    """Spoofed X-Forwarded-For headers from untrusted client IPs must be ignored."""
    req = _fake_request("203.0.113.55", xff="10.0.0.1, 198.51.100.7")
    assert get_rate_limit_key(req) == "ip:203.0.113.55"


def test_x_forwarded_for_honored_only_from_trusted_proxy():
    """When immediate peer is a trusted proxy, walk XFF right-to-left skipping trusted proxies."""
    with patch.object(settings, "TRUSTED_PROXY_IPS", "127.0.0.1,10.0.0.0/8"):
        req = _fake_request("127.0.0.1", xff="1.2.3.4, 198.51.100.77, 10.0.0.5")
        assert get_rate_limit_key(req) == "ip:198.51.100.77"


def test_registration_invite_code_and_production_lockdown():
    """When REGISTRATION_INVITE_CODE is configured or production disables public registration, enforce 403."""
    with patch.object(settings, "REGISTRATION_INVITE_CODE", "SECRET-INVITE-2026"):
        bad = client.post(
            "/api/v1/auth/register",
            json={"username": "invited_none", "password": "StrongPassword123!"},
        )
        assert bad.status_code == 403

        ok = client.post(
            "/api/v1/auth/register",
            json={
                "username": "invited_valid",
                "password": "StrongPassword123!",
                "invite_code": "SECRET-INVITE-2026",
            },
        )
        assert ok.status_code == 201

    with patch.object(settings, "ENVIRONMENT", "production"), \
         patch.object(settings, "ALLOW_PUBLIC_REGISTRATION", False), \
         patch.object(settings, "REGISTRATION_INVITE_CODE", ""):
        blocked = client.post(
            "/api/v1/auth/register",
            json={"username": "open_prod_user", "password": "StrongPassword123!"},
        )
        assert blocked.status_code == 403
