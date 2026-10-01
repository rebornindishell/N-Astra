from typing import List, Optional
from pydantic import BaseModel, Field


class TechnologyItem(BaseModel):
    name: str
    target_url: str
    template_id: Optional[str] = None
    matcher_name: Optional[str] = None


class TechnologyResult(BaseModel):
    root_domain: str
    total_targets_scanned: int = 0
    technologies: List[TechnologyItem] = Field(default_factory=list)
    duration_seconds: float = 0.0
    error: Optional[str] = None
