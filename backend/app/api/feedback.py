"""
Investigation feedback and analyst rating endpoints.
"""
from typing import List
from fastapi import APIRouter, Depends, Query
from app.models.feedback import UserFeedback, UserFeedbackCreate, feedback_store
from app.models.user import User, UserRole
from app.security.auth import get_current_user

router = APIRouter(prefix="/api/v1/feedback", tags=["Investigation Feedback & Ratings"])


@router.post("")
async def submit_investigation_feedback(
    req: UserFeedbackCreate,
    current_user: User = Depends(get_current_user),
):
    """Submit user satisfaction rating on an investigation result."""
    feedback = UserFeedback(**req.model_dump(), user_id=current_user.id)
    feedback_store.submit_feedback(feedback)
    return {"message": "Feedback submitted successfully", "id": feedback.id}


@router.get("/recent", response_model=List[UserFeedback])
async def get_recent_feedback(
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
) -> List[UserFeedback]:
    """Retrieve recent feedback: admins see all feedback; analysts see only their own."""
    scoped_user = None if current_user.role == UserRole.admin else current_user.id
    return feedback_store.list_feedback(limit=limit, user_id=scoped_user)
