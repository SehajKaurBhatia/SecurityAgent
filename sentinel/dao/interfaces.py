"""Abstract DAO interfaces decouple the Sentinel agent from storage details.

In an interview, explain that swapping from InMemoryJsonDAO to PostgreSQL
only requires implementing these interfaces with SQLAlchemy or psycopg.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from sentinel.models.domain import (
    ActionLog,
    ApprovalRequest,
    Finding,
    Incident,
    Investigation,
)


class FindingDAO(ABC):
    @abstractmethod
    def save(self, finding: Finding) -> Finding: ...

    @abstractmethod
    def get(self, finding_id: str) -> Finding | None: ...

    @abstractmethod
    def list_all(self, file_path: str | None = None, category: str | None = None) -> list[Finding]: ...


class InvestigationDAO(ABC):
    @abstractmethod
    def save(self, investigation: Investigation) -> Investigation: ...

    @abstractmethod
    def get(self, investigation_id: str) -> Investigation | None: ...

    @abstractmethod
    def list_recent(self, limit: int = 20) -> list[Investigation]: ...


class IncidentDAO(ABC):
    @abstractmethod
    def save(self, incident: Incident) -> Incident: ...

    @abstractmethod
    def get(self, incident_id: str) -> Incident | None: ...

    @abstractmethod
    def list_all(self) -> list[Incident]: ...


class ActionLogDAO(ABC):
    @abstractmethod
    def append(self, entry: ActionLog) -> ActionLog: ...

    @abstractmethod
    def list_by_investigation(self, investigation_id: str) -> list[ActionLog]: ...

    @abstractmethod
    def list_all(self) -> list[ActionLog]: ...


class ApprovalDAO(ABC):
    @abstractmethod
    def save(self, request: ApprovalRequest) -> ApprovalRequest: ...

    @abstractmethod
    def get(self, approval_id: str) -> ApprovalRequest | None: ...

    @abstractmethod
    def list_pending(self) -> list[ApprovalRequest]: ...


class RepoContextDAO(ABC):
    """Provides read access to repository files, commits, deployments, and logs."""

    @abstractmethod
    def get_file(self, file_path: str) -> str | None: ...

    @abstractmethod
    def list_files(self) -> list[str]: ...

    @abstractmethod
    def get_recent_commits(self, service: str | None = None, limit: int = 10) -> list[dict[str, Any]]: ...

    @abstractmethod
    def get_commit(self, commit_sha: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def get_recent_deployments(self, service: str | None = None) -> list[dict[str, Any]]: ...

    @abstractmethod
    def query_logs(
        self,
        service: str | None = None,
        keyword: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]: ...
