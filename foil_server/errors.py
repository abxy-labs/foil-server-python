from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class FoilConfigurationError(Exception):
    """Raised when the client is missing required configuration."""


class FoilTokenVerificationError(Exception):
    """Raised when a sealed Foil token cannot be verified."""


@dataclass(slots=True)
class FoilApiError(Exception):
    status: int
    code: str
    message: str
    request_id: str | None = None
    field_errors: list[dict[str, Any]] = field(default_factory=list)
    docs_url: str | None = None
    body: Any = None
    retry_after: int | None = None
    """Seconds from the ``Retry-After`` header, or ``None`` when it is absent or not a non-negative integer."""

    def __str__(self) -> str:
        return self.message
