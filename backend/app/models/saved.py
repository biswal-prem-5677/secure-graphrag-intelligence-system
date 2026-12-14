"""
SavedInvestigation model and persistent store with database backing and strict multi-user isolation.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional, TypeVar
from pydantic import BaseModel, Field
from app.db.repository import SavedInvestigationRepository
from app.schemas.schemas import ConfidenceLevel, EvidenceRecord, GraphData, RelationshipStep

T = TypeVar("T")


def _load_json(raw: Optional[str], default: T) -> T:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _normalize_confidence(value: Any) -> str:
    if hasattr(value, "value"):
        return str(value.value)
    return str(value).replace("ConfidenceLevel.", "")


class SavedInvestigationCreate(BaseModel):
    query_id: str
    query: str
    title: Optional[str] = None
    answer: str
    confidence: ConfidenceLevel
    confidence_explanation: str
    graph_data: GraphData = Field(default_factory=GraphData)
    relationship_paths: List[RelationshipStep] = Field(default_factory=list)
    evidence_records: List[EvidenceRecord] = Field(default_factory=list)
    cited_sources: List[str] = Field(default_factory=list)


class SavedInvestigation(SavedInvestigationCreate):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_id: str
    saved_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def _to_pydantic(db_inv) -> SavedInvestigation:
    gdata = _load_json(db_inv.graph_data_json, {})
    rpaths = _load_json(db_inv.relationship_paths_json, [])
    erecs = _load_json(db_inv.evidence_records_json, [])
    csources = _load_json(db_inv.cited_sources_json, [])

    try:
        conf_enum = ConfidenceLevel(_normalize_confidence(db_inv.confidence))
    except Exception:
        conf_enum = ConfidenceLevel.HIGH

    return SavedInvestigation(
        id=db_inv.id,
        user_id=db_inv.user_id,
        query_id=db_inv.query_id,
        query=db_inv.query,
        title=db_inv.title,
        answer=db_inv.answer,
        confidence=conf_enum,
        confidence_explanation=db_inv.confidence_explanation,
        graph_data=GraphData(**gdata) if isinstance(gdata, dict) else GraphData(),
        relationship_paths=[RelationshipStep(**p) if isinstance(p, dict) else p for p in rpaths],
        evidence_records=[EvidenceRecord(**e) if isinstance(e, dict) else e for e in erecs],
        cited_sources=csources,
        saved_at=db_inv.saved_at,
    )


class SavedInvestigationStore:
    """Thread-safe persistent store for saved investigations with strict user isolation."""

    def save(self, user_id: str, record: SavedInvestigationCreate) -> SavedInvestigation:
        title = record.title or (record.query[:50] + "..." if len(record.query) > 50 else record.query)
        data = record.model_dump()
        data["title"] = title
        data["confidence"] = _normalize_confidence(data.get("confidence", "HIGH"))
        db_rec = SavedInvestigationRepository.create(user_id=user_id, record_data=data)
        return _to_pydantic(db_rec)


    def list_for_user(self, user_id: str) -> List[SavedInvestigation]:
        """Return all investigations belonging to user_id, sorted by newest first."""
        db_items = SavedInvestigationRepository.list_for_user(user_id)
        return [_to_pydantic(it) for it in db_items]

    def get(self, user_id: str, inv_id: str) -> Optional[SavedInvestigation]:
        """Get investigation if owned by user_id (anti-IDOR)."""
        db_item = SavedInvestigationRepository.get(user_id, inv_id)
        if not db_item:
            return None
        return _to_pydantic(db_item)

    def update_title(self, user_id: str, inv_id: str, new_title: str) -> Optional[SavedInvestigation]:
        db_item = SavedInvestigationRepository.update_title(user_id, inv_id, new_title)
        if not db_item:
            return None
        return _to_pydantic(db_item)

    def delete(self, user_id: str, inv_id: str) -> bool:
        return SavedInvestigationRepository.delete(user_id, inv_id)


saved_store = SavedInvestigationStore()
