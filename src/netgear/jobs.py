"""One-use operator approvals for launching fixed Semaphore UI task templates."""

import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, Self
from uuid import UUID

import httpx
from pydantic import UUID4, AwareDatetime, BaseModel, Field, HttpUrl, SecretStr, model_validator

from ._model import Record
from .soap import RouterError

__all__ = ["JobDispatcher", "JobGrant", "JobPolicy", "JobReceipt"]

type _Operation = Literal[
    "apply_dhcp_reservation", "configure_ip_passthrough", "change_firewall_rules", "restore_router_config"
]
type _Id = Annotated[int, Field(strict=True, gt=0)]


class JobGrant(Record):
    """Bind a single approved change to a dedicated template controlled outside MCP."""

    approval_id: UUID4
    operation: _Operation
    authorization: Literal["scoped", "explicit"]
    template_id: _Id
    expires_at: AwareDatetime

    @model_validator(mode="after")
    def _scope(self) -> Self:
        """Only DHCP reservations can use scoped approval."""
        if self.operation != "apply_dhcp_reservation" and self.authorization != "explicit":
            raise ValueError("Explicit approval required.")
        return self


class JobPolicy(Record):
    """Private operator configuration. No caller-selected project, target, arguments or URL."""

    origin: HttpUrl
    project_id: _Id
    grants: tuple[JobGrant, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate(self) -> Self:
        """Require an HTTPS origin and unambiguous, separate reviewed templates."""
        url = self.origin
        if (
            url.scheme != "https"
            or url.username is not None
            or url.password is not None
            or url.path != "/"
            or url.query is not None
            or url.fragment is not None
        ):
            raise ValueError("Use an HTTPS origin.")
        if len({g.approval_id for g in self.grants}) != len(self.grants) or len(
            {g.template_id for g in self.grants}
        ) != len(self.grants):
            raise ValueError("Each grant needs a unique ID and template.")
        return self


class _Launch(Record):
    """Semaphore launch request deliberately excludes runtime overrides."""

    template_id: _Id


class _Task(BaseModel):
    """Project just the task identifiers from the Semaphore response."""

    id: _Id
    template_id: _Id
    project_id: _Id


class JobReceipt(Record):
    """A task submission receipt, never a claim that a device changed."""

    operation: _Operation
    task_id: _Id
    status: Literal["submitted"] = "submitted"


def _load_policy(path: Path) -> JobPolicy:
    """Load a private, regular file under the server account's control."""
    try:
        parent = path.parent.stat()
        if (
            not path.is_absolute()
            or path.resolve(strict=True) != path
            or parent.st_uid != os.getuid()
            or parent.st_mode & 0o077
            or not path.is_file()
        ):
            raise ValueError
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError
            return JobPolicy.model_validate_json(stream.read())
    except (OSError, ValueError, RuntimeError):
        raise RouterError("Invalid or unavailable private Semaphore job policy.") from None


class JobDispatcher:
    """Launch approved templates once, including across concurrent server processes."""

    def __init__(self, path: Path, token: SecretStr) -> None:
        """Pin the operator policy and keep the API token out of all tool schemas."""
        if (
            not token.get_secret_value()
            or not token.get_secret_value().isascii()
            or any(not 33 <= ord(ch) <= 126 for ch in token.get_secret_value())
        ):
            raise RouterError("Set NETGEAR_SEMAPHORE_TOKEN in the server environment.")
        self._path = path
        self._policy = _load_policy(path)
        self._token = token

    def _claim(self, operation: _Operation, approval_id: UUID) -> JobGrant:
        """Persist a single-use claim before network I/O. A failed launch also consumes it."""
        if _load_policy(self._path) != self._policy:
            raise RouterError("Job policy changed. Restart with a reviewed policy.")
        grant = next(
            (g for g in self._policy.grants if g.approval_id == approval_id and g.operation == operation), None
        )
        now = datetime.now(UTC)
        if grant is None or grant.expires_at <= now:
            raise RouterError("No current approval for this operation.")
        claim = self._path.parent / f".consumed-{approval_id.hex}"
        try:
            fd = os.open(claim, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                stream.write(f"{now.isoformat()} {operation} {self._policy.project_id} {grant.template_id}\n")
                stream.flush()
                os.fsync(stream.fileno())
        except OSError:
            raise RouterError("Approval already consumed or could not be reserved.") from None
        return grant

    async def _submit(self, operation: _Operation, approval_id: UUID) -> JobReceipt:
        """Request one fixed task and validate its identity without following redirects or retrying."""
        grant = self._claim(operation, approval_id)
        url = f"{self._policy.origin}api/project/{self._policy.project_id}/tasks"
        headers = {
            "Authorization": f"Bearer {self._token.get_secret_value()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=15) as client:
                response = await client.post(
                    url, headers=headers, content=_Launch(template_id=grant.template_id).model_dump_json()
                )
                response.raise_for_status()
                task = _Task.model_validate_json(response.content)
                if task.project_id != self._policy.project_id or task.template_id != grant.template_id:
                    raise ValueError
        except (httpx.HTTPError, ValueError):
            raise RouterError(
                "Submission unconfirmed. Approval consumed. Inspect Semaphore before any new attempt."
            ) from None
        return JobReceipt(operation=operation, task_id=task.id)

    async def apply_dhcp_reservation(self, approval_id: UUID) -> JobReceipt:
        """Launch the single reviewed DHCP reservation job covered by this scoped approval."""
        return await self._submit("apply_dhcp_reservation", approval_id)

    async def configure_ip_passthrough(self, approval_id: UUID) -> JobReceipt:
        """Launch an explicitly approved upstream gateway passthrough job."""
        return await self._submit("configure_ip_passthrough", approval_id)

    async def change_firewall_rules(self, approval_id: UUID) -> JobReceipt:
        """Launch an explicitly approved firewall job. This can expose LAN services."""
        return await self._submit("change_firewall_rules", approval_id)

    async def restore_router_config(self, approval_id: UUID) -> JobReceipt:
        """Launch an explicitly approved configuration restore job. Connectivity can be lost."""
        return await self._submit("restore_router_config", approval_id)
