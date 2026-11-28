"""In-memory and JSON-file-backed DAO implementations.

Demonstrates clean Data Access Object (DAO) separation with zero database setup.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Generic, TypeVar

from pydantic import BaseModel

from sentinel.dao.interfaces import (
    ActionLogDAO,
    ApprovalDAO,
    FindingDAO,
    IncidentDAO,
    InvestigationDAO,
    RepoContextDAO,
)
from sentinel.dao.seed_data import (
    SEED_COMMITS,
    SEED_DEPLOYMENTS,
    SEED_FILES,
    SEED_LOGS,
)
from sentinel.models.domain import (
    ActionLog,
    ApprovalRequest,
    Finding,
    Incident,
    Investigation,
)

T = TypeVar("T", bound=BaseModel)


class _BaseJsonStore(Generic[T]):
    """Shared in-memory + optional JSON-file persistence helper for DAOs."""

    def __init__(self, model_cls: type[T], key_attr: str, json_path: Path | None = None):
        self._model_cls = model_cls
        self._key_attr = key_attr
        self._json_path = json_path
        self._items: dict[str, T] = {}
        self._load()

    def _load(self) -> None:
        if self._json_path and self._json_path.exists():
            raw = json.loads(self._json_path.read_text(encoding="utf-8"))
            for item_dict in raw:
                obj = self._model_cls.model_validate(item_dict)
                self._items[getattr(obj, self._key_attr)] = obj

    def _flush(self) -> None:
        if self._json_path:
            self._json_path.parent.mkdir(parents=True, exist_ok=True)
            data = [item.model_dump(mode="json") for item in self._items.values()]
            self._json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def upsert(self, item: T) -> T:
        self._items[getattr(item, self._key_attr)] = item
        self._flush()
        return item

    def get(self, key: str) -> T | None:
        return self._items.get(key)

    def all(self) -> list[T]:
        return list(self._items.values())


class InMemoryJsonFindingDAO(FindingDAO):
    def __init__(self, json_path: Path | None = None):
        self._store = _BaseJsonStore(Finding, "finding_id", json_path)

    def save(self, finding: Finding) -> Finding:
        return self._store.upsert(finding)

    def get(self, finding_id: str) -> Finding | None:
        return self._store.get(finding_id)

    def list_all(self, file_path: str | None = None, category: str | None = None) -> list[Finding]:
        results = self._store.all()
        if file_path:
            results = [f for f in results if f.file_path == file_path]
        if category:
            results = [f for f in results if f.category.lower() == category.lower()]
        return results


class InMemoryJsonInvestigationDAO(InvestigationDAO):
    def __init__(self, json_path: Path | None = None):
        self._store = _BaseJsonStore(Investigation, "investigation_id", json_path)

    def save(self, investigation: Investigation) -> Investigation:
        return self._store.upsert(investigation)

    def get(self, investigation_id: str) -> Investigation | None:
        return self._store.get(investigation_id)

    def list_recent(self, limit: int = 20) -> list[Investigation]:
        items = sorted(self._store.all(), key=lambda x: x.created_at, reverse=True)
        return items[:limit]


class InMemoryJsonIncidentDAO(IncidentDAO):
    def __init__(self, json_path: Path | None = None):
        self._store = _BaseJsonStore(Incident, "incident_id", json_path)

    def save(self, incident: Incident) -> Incident:
        return self._store.upsert(incident)

    def get(self, incident_id: str) -> Incident | None:
        return self._store.get(incident_id)

    def list_all(self) -> list[Incident]:
        return self._store.all()


class InMemoryJsonActionLogDAO(ActionLogDAO):
    def __init__(self, json_path: Path | None = None):
        self._store = _BaseJsonStore(ActionLog, "log_id", json_path)

    def append(self, entry: ActionLog) -> ActionLog:
        return self._store.upsert(entry)

    def list_by_investigation(self, investigation_id: str) -> list[ActionLog]:
        return [e for e in self._store.all() if e.investigation_id == investigation_id]

    def list_all(self) -> list[ActionLog]:
        return self._store.all()


class InMemoryJsonApprovalDAO(ApprovalDAO):
    def __init__(self, json_path: Path | None = None):
        self._store = _BaseJsonStore(ApprovalRequest, "approval_id", json_path)

    def save(self, request: ApprovalRequest) -> ApprovalRequest:
        return self._store.upsert(request)

    def get(self, approval_id: str) -> ApprovalRequest | None:
        return self._store.get(approval_id)

    def list_pending(self) -> list[ApprovalRequest]:
        return [r for r in self._store.all() if r.status.value == "pending_approval"]


class SeededRepoContextDAO(RepoContextDAO):
    """Repository context DAO backed by seeded realistic code, commits, deployments, and logs."""

    def __init__(self) -> None:
        self._files = dict(SEED_FILES)
        self._commits = list(SEED_COMMITS)
        self._deployments = list(SEED_DEPLOYMENTS)
        self._logs = list(SEED_LOGS)

    def get_file(self, file_path: str) -> str | None:
        return self._files.get(file_path)

    def list_files(self) -> list[str]:
        return sorted(self._files.keys())

    def get_recent_commits(self, service: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
        commits = self._commits
        if service:
            commits = [c for c in commits if c.get("service") == service]
        return commits[:limit]

    def get_commit(self, commit_sha: str) -> dict[str, Any] | None:
        for commit in self._commits:
            if commit["sha"] == commit_sha:
                return commit
        return None

    def get_recent_deployments(self, service: str | None = None) -> list[dict[str, Any]]:
        if service:
            return [d for d in self._deployments if d.get("service") == service]
        return list(self._deployments)

    def query_logs(
        self,
        service: str | None = None,
        keyword: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        logs = self._logs
        if service:
            logs = [entry for entry in logs if entry.get("service") == service]
        if keyword:
            kw = keyword.lower()
            logs = [
                entry
                for entry in logs
                if kw in json.dumps(entry).lower()
            ]
        return logs[:limit]


class DAOContainer:
    """Factory/container bundling all DAOs for dependency injection into the agent."""

    def __init__(self, backend: str = "json", data_dir: str = "./data") -> None:
        base = Path(data_dir) if backend == "json" else None
        self.findings: FindingDAO = InMemoryJsonFindingDAO(base / "findings.json" if base else None)
        self.investigations: InvestigationDAO = InMemoryJsonInvestigationDAO(
            base / "investigations.json" if base else None
        )
        self.incidents: IncidentDAO = InMemoryJsonIncidentDAO(base / "incidents.json" if base else None)
        self.action_logs: ActionLogDAO = InMemoryJsonActionLogDAO(base / "action_logs.json" if base else None)
        self.approvals: ApprovalDAO = InMemoryJsonApprovalDAO(base / "approvals.json" if base else None)
        self.repo_context: RepoContextDAO = SeededRepoContextDAO()
