"""Shared validation policy for records owned by the SDK."""

from pydantic import BaseModel, ConfigDict

__all__ = ["Record"]


class Record(BaseModel):
    """Reject unknown fields and validate defaults without echoing sensitive inputs."""

    model_config = ConfigDict(extra="forbid", frozen=True, validate_default=True, hide_input_in_errors=True)
