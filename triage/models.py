"""Data models for structured malware triage reporting."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


@dataclass
class Alert:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category: str
    title: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class SignatureInfo:
    path: str
    status: str  # Valid, NotSigned, HashMismatch, Expired, Revoked, Distrusted, Error, Missing
    status_code: int = 0
    signature_type: str = ""  # Embedded, Catalog, None
    signer: str = ""
    catalog_path: str = ""
    error: str = ""

    @property
    def is_valid(self) -> bool:
        return self.status == "Valid"

    def short_label(self) -> str:
        if self.status == "Valid":
            parts = ["Valid"]
            if self.signature_type:
                parts.append(self.signature_type)
            if self.signer:
                parts.append(self.signer)
            return f"{parts[0]} ({', '.join(parts[1:])})" if len(parts) > 1 else "Valid"
        if self.signer:
            return f"{self.status} ({self.signer})"
        return self.status


@dataclass
class ProcessInfo:
    pid: int
    ppid: int
    name: str
    parent_name: str = ""
    executable_path: str = ""
    command_line: str = ""
    username: str = ""
    created_at: str = ""
    sha256: str = ""
    signature: SignatureInfo | None = None
    flags: list[str] = field(default_factory=list)


@dataclass
class LnkInfo:
    lnk_path: str
    target_path: str = ""
    arguments: str = ""
    working_dir: str = ""
    icon_location: str = ""
    description: str = ""
    relative_path: str = ""
    target_signature: SignatureInfo | None = None
    target_sha256: str = ""
    parse_source: str = ""
    error: str = ""


@dataclass
class TriageReport:
    metadata: dict[str, Any] = field(default_factory=dict)
    alerts: list[Alert] = field(default_factory=list)
    processes: dict[str, Any] = field(default_factory=dict)
    browsers: dict[str, Any] = field(default_factory=dict)
    persistence: dict[str, Any] = field(default_factory=dict)
    security: dict[str, Any] = field(default_factory=dict)
    network: dict[str, Any] = field(default_factory=dict)
    recent_files: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def add_alert(
        self,
        severity: str,
        category: str,
        title: str,
        detail: str,
        evidence: dict[str, Any] | None = None,
    ) -> None:
        self.alerts.append(
            Alert(
                severity=severity.upper(),
                category=category,
                title=title,
                detail=detail,
                evidence=evidence or {},
            )
        )

    def add_error(self, context: str, message: str) -> None:
        self.errors.append(f"[{context}] {message}")

    def sorted_alerts(self) -> list[Alert]:
        return sorted(
            self.alerts,
            key=lambda a: (SEVERITY_ORDER.get(a.severity, 99), a.category, a.title),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
