"""Explicit application configuration for one router."""

import os
from ipaddress import IPv4Address
from pathlib import Path
from typing import Final, Self

from dotenv import dotenv_values
from pydantic import Field, SecretStr, field_validator

from ._model import Record

__all__ = ["ADDRESS", "API_TOKEN", "PASSWORD", "USERNAME", "RouterConfig"]

ADDRESS: Final[str] = "ADDRESS"
USERNAME: Final[str] = "USERNAME"
PASSWORD: Final[str] = "PASSWORD"
API_TOKEN: Final[str] = "NETGEAR_API_TOKEN"


class RouterConfig(Record):
    """Resolved LAN target and administrator credentials, excluded from exports."""

    address: IPv4Address = Field(description="Private IPv4 address of the router on the LAN.")
    username: str = Field(description="Router administrator account.", min_length=1, repr=False, exclude=True)
    password: SecretStr = Field(description="Router administrator password.", min_length=1, repr=False, exclude=True)

    @field_validator("address")
    @classmethod
    def _lan(cls, address: IPv4Address) -> IPv4Address:
        if not address.is_private or address.is_unspecified or address.is_loopback:
            raise ValueError("Expected a private router IPv4 address.")
        return address

    @classmethod
    def load(cls, *, host: str | None = None, username: str | None = None, path: Path = Path(".env")) -> Self:
        """Resolve overrides, then literal dotenv values, then the process environment."""
        values = dotenv_values(path, interpolate=False)
        return cls.model_validate(
            {
                "address": host if host is not None else values.get(ADDRESS, os.getenv(ADDRESS)),
                "username": username if username is not None else values.get(USERNAME, os.getenv(USERNAME)),
                "password": values.get(PASSWORD, os.getenv(PASSWORD)),
            }
        )
