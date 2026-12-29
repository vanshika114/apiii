"""Schemas for target management."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class TargetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    base_url: str = Field(min_length=1, max_length=500)
    description: str = ""
    target_type: Literal["external", "lab"] = "external"

    @field_validator("base_url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if not value.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        return value


class TargetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None


class TargetOut(BaseModel):
    id: int
    name: str
    base_url: str
    description: str
    target_type: str
    is_local: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class SpecImportRequest(BaseModel):
    """Import an OpenAPI spec (JSON/YAML) for a target.

    Exactly one of ``content`` or ``spec_url`` should be provided.
    """

    content: str | None = None
    spec_url: str | None = None
    name: str = "imported-spec"
