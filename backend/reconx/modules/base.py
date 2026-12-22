"""Module contract: specs, results and the execution context."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from sqlalchemy.orm import Session

from ..db.models import Evidence, Finding, utcnow
from ..core.validation import TargetInfo


class ScopeError(RuntimeError):
    """Raised when a target violates scope/authorization rules at run time."""


@dataclass(frozen=True)
class ModuleSpec:
    """Static description of a reconnaissance module.

    activity:
      * passive  - no packets are sent to the target (RDAP, CT logs, passive sources)
      * contact  - makes HTTP/TLS requests to the target (httpx, whatweb, wafw00f, testssl)
      * active   - port scanning / version probing (naabu, nmap); needs authorization
    """

    name: str
    title: str
    description: str
    activity: str = "passive"  # passive | contact | active
    phase: int = 2
    order: int = 100
    timeout_s: int = 0  # 0 -> use settings scan.module_timeout_s

    def __post_init__(self) -> None:
        if self.activity not in ("passive", "contact", "active"):
            raise ValueError(f"invalid activity: {self.activity}")

    @property
    def needs_authorization(self) -> bool:
        return self.activity != "passive"


@dataclass
class ModuleResult:
    status: str = "completed"  # completed | skipped | failed
    summary: str = ""
    counts: dict[str, int] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)


class ModuleContext:
    """Everything a module runner gets. One context per (scan, module) run.

    `db` is a dedicated Session for this module run; evidence / findings are
    committed when the runner returns. `log()` writes immediately through
    `log_sink` so progress is visible while the module is still running.
    """

    def __init__(
        self,
        *,
        scan_id: int,
        client_id: int | None = None,
        project_id: int | None = None,
        initiated_by_user_id: int | None = None,
        module_name: str = "",
        target: TargetInfo | None = None,
        mode: str,
        profile: str,
        authorized: bool,
        db: Session,
        settings: dict[str, Any],
        log_sink: Callable[[int, str, str, str], None] | None = None,
    ) -> None:
        self.scan_id = scan_id
        self.client_id = client_id
        self.project_id = project_id
        self.initiated_by_user_id = initiated_by_user_id
        self.module_name = module_name
        self.target = target
        self.mode = mode
        self.profile = profile
        self.authorized = authorized
        self.db = db
        self.settings = settings
        self._log_sink = log_sink

    # -- output helpers ----------------------------------------------------
    def log(self, message: str, level: str = "INFO") -> None:
        if self._log_sink is not None:
            self._log_sink(self.scan_id, self.module_name, level, message)

    def record_evidence(
        self,
        kind: str,
        payload: dict | list | None,
        *,
        source: str | None = None,
        source_url: str | None = None,
        note: str | None = None,
        collected_at=None,
    ) -> int:
        """Persist raw evidence and return its id (flushed so ids are usable)."""
        ev = Evidence(
            scan_id=self.scan_id,
            client_id=self.client_id,
            project_id=self.project_id,
            module=self.module_name,
            kind=kind,
            source=source,
            source_url=source_url,
            note=note,
            payload_json=payload,
            collected_at=collected_at or utcnow(),
        )
        self.db.add(ev)
        # Commit immediately: (1) evidence survives a later module failure,
        # (2) the SQLite write lock is not held while other sessions (log sink)
        # write concurrently.
        self.db.commit()
        return ev.id

    def add_finding(
        self,
        title: str,
        *,
        description: str | None = None,
        severity: str = "info",
        classification: str = "observation",
        confidence: str = "medium",
        category: str | None = None,
        evidence_id: int | None = None,
    ) -> int:
        """Persist a finding.

        classification distinguishes what we actually know:
          confirmed     - verified by direct evidence
          observation   - heuristic / best-effort observation (default)
          informational - informational note, not a weakness
        """
        if classification not in ("confirmed", "observation", "informational"):
            raise ValueError(f"invalid classification: {classification}")
        f = Finding(
            scan_id=self.scan_id,
            client_id=self.client_id,
            project_id=self.project_id,
            module=self.module_name,
            title=title[:200],
            description=description,
            severity=severity,
            category=category,
            classification=classification,
            confidence=confidence,
            evidence_id=evidence_id,
        )
        self.db.add(f)
        self.db.commit()
        return f.id
