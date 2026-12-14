"""
Authentication API endpoints: registration, login, logout, and current user info.
Issues httpOnly SameSite=Lax JWT cookies for browser clients alongside Bearer tokens for API clients.
"""
import hmac
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from app.core.config import settings
from app.core.logging import get_logger
from app.db.repository import ProfileRepository, SubscriptionRepository, UserRepository
from app.models.user import User, UserRole, user_store
from app.schemas.schemas import RESERVED_USERNAMES, LoginRequest, LoginResponse, RegisterRequest, UserResponse
from app.security.auth import create_access_token, get_current_user, hash_password, verify_password
from app.security.rate_limiter import RateLimiter, check_rate_limit

logger = get_logger("api_auth")
router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])
auth_limiter = RateLimiter(max_requests=20, window_seconds=60)


def _set_auth_cookie(response: Response, token: str) -> None:
    """Attach JWT inside an HttpOnly cookie so frontend pages never store tokens in localStorage."""
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        samesite="lax",
        secure=(settings.ENVIRONMENT == "production"),
        max_age=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )


@router.post("/register", response_model=LoginResponse, status_code=status.HTTP_201_CREATED)
async def register(req: RegisterRequest, request: Request, response: Response) -> LoginResponse:
    """User registration endpoint with reserved-username protection and optional invite-code gating."""
    check_rate_limit(request, auth_limiter, username=req.username)

    if req.username.strip().lower() in RESERVED_USERNAMES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT if hasattr(status, "HTTP_422_UNPROCESSABLE_CONTENT") else 422,
            detail="Username is reserved and cannot be registered",
        )

    # Enforce invite code when configured OR when in production with closed public registration
    expected_invite = getattr(settings, "REGISTRATION_INVITE_CODE", "")
    if expected_invite:
        if not req.invite_code or not hmac.compare_digest(req.invite_code.strip(), expected_invite):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Valid registration invite code required",
            )
    elif not settings.is_public_registration_open():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public self-registration is disabled in this environment; an invite code or admin provisioning is required",
        )

    # Check for duplicate username (case-insensitive)
    if user_store.user_exists(req.username):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username is already registered",
        )

    # Check for duplicate email if provided
    if req.email and UserRepository.get_by_email(req.email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email address is already registered",
        )

    # Hash password securely with bcrypt
    hashed_pw = hash_password(req.password)

    # Persist user in database
    db_user = UserRepository.create(
        username=req.username,
        hashed_password=hashed_pw,
        email=req.email,
        role=UserRole.analyst.value,
    )

    # Initialize default user profile & subscription tier
    ProfileRepository.get_or_create(
        user_id=db_user.id,
        display_name=req.username,
        email=req.email,
    )
    SubscriptionRepository.get_or_create(user_id=db_user.id)

    logger.info("user_registered_successfully", username=req.username)

    token = create_access_token({"sub": db_user.username, "role": db_user.role})
    _set_auth_cookie(response, token)
    return LoginResponse(
        access_token=token,
        token_type="Bearer",
        username=db_user.username,
        role=db_user.role,
    )


@router.post("/login", response_model=LoginResponse)
async def login(req: LoginRequest, request: Request, response: Response) -> LoginResponse:
    """Authenticate user with username and password, issuing an HttpOnly JWT cookie and response token."""
    check_rate_limit(request, auth_limiter, username=req.username)
    user = user_store.get_user(req.username)
    if not user or not verify_password(req.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )
    if user.disabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account has been disabled",
        )

    token = create_access_token({"sub": user.username, "role": user.role.value})
    _set_auth_cookie(response, token)
    return LoginResponse(
        access_token=token,
        token_type="Bearer",
        username=user.username,
        role=user.role.value,
    )


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Return authenticated current user profile without sensitive fields."""
    return UserResponse(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        role=current_user.role.value,
        disabled=current_user.disabled,
    )


@router.post("/logout")
async def logout(response: Response, request: Request):
    """Clear the HttpOnly auth cookie and acknowledge logout."""
    response.delete_cookie(key="access_token", path="/", samesite="lax")
    logger.info("user_logged_out", has_cookie=bool(request.cookies.get("access_token")))
    return {"message": "Logged out successfully"}
