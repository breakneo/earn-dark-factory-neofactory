"""Domain primitives, dependencies, bi-temporal events, and acceptances (Stage 4)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.versions import ParsedVersion, parse_ecosystem_version

PACKAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z", re.ASCII)
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z", re.ASCII)

PackageKey = tuple[str, str]  # (ecosystem, package)


def is_valid_package(value: Any) -> bool:
    return isinstance(value, str) and PACKAGE_RE.fullmatch(value) is not None


def is_valid_id(value: Any) -> bool:
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def sla_days_for_severity(severity: int) -> int:
    """Return fix-by offset in days for an advisory severity (§9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def exposure_weight(
    *,
    criticality: int,
    severity: int,
    exploited: bool,
    overdue: bool,
    accepted: bool = False,
) -> int:
    """Compute exact integer exposure weight on a day (§11, Stage 4 accepted risk)."""
    if accepted:
        return 0
    exploited_mult = 10 if exploited else 1
    overdue_mult = 5 if overdue else 1
    return criticality * severity * exploited_mult * overdue_mult


@dataclass(frozen=True, slots=True)
class VersionRange:
    introduced: str | None
    fixed: str | None
    introduced_parsed: ParsedVersion | None = field(repr=False)
    fixed_parsed: ParsedVersion | None = field(repr=False)

    @classmethod
    def from_raw(
        cls, ecosystem: str, introduced: str | None, fixed: str | None
    ) -> VersionRange:
        intro_p = (
            parse_ecosystem_version(ecosystem, introduced)
            if introduced is not None
            else None
        )
        fixed_p = (
            parse_ecosystem_version(ecosystem, fixed)
            if fixed is not None
            else None
        )
        return cls(
            introduced=introduced,
            fixed=fixed,
            introduced_parsed=intro_p,
            fixed_parsed=fixed_p,
        )

    def contains(self, version: ParsedVersion) -> bool:
        if self.introduced_parsed is not None and version < self.introduced_parsed:
            return False
        if self.fixed_parsed is not None and version >= self.fixed_parsed:
            return False
        return True

    def to_dict(self) -> dict[str, str | None]:
        return {"introduced": self.introduced, "fixed": self.fixed}


@dataclass(frozen=True, slots=True)
class Requirement:
    package: str
    range: VersionRange

    def to_dict(self) -> dict[str, Any]:
        return {"package": self.package, "range": self.range.to_dict()}


@dataclass(frozen=True, slots=True)
class Caller:
    role: str  # "feed" | "scanner" | "ops" | "team"
    team_id: str | None = None

    @property
    def caller_id(self) -> str:
        if self.role == "team":
            assert self.team_id is not None
            return f"team:{self.team_id}"
        return f"role:{self.role}"

    @classmethod
    def from_caller_id(cls, caller_id: str) -> Caller:
        if caller_id.startswith("role:"):
            return cls(role=caller_id[5:], team_id=None)
        if caller_id.startswith("team:"):
            return cls(role="team", team_id=caller_id[5:])
        raise ValueError(f"Invalid caller_id: {caller_id}")


@dataclass(slots=True)
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    packages: dict[PackageKey, str] = field(default_factory=dict)
    last_scan_day: int | None = None

    def in_window(self, day: int) -> bool:
        return (day % 7) in self.windows

    def to_dict(self) -> dict[str, Any]:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {"ecosystem": eco, "package": pkg, "version": self.packages[(eco, pkg)]}
                for (eco, pkg) in sorted(self.packages)
            ],
            "last_scan_day": self.last_scan_day,
        }


@dataclass(slots=True)
class Release:
    ecosystem: str
    package: str
    version: str
    parsed: ParsedVersion
    day: int
    requires: list[Requirement] = field(default_factory=list)
    yanked_day: int | None = None

    @property
    def is_yanked(self) -> bool:
        return self.yanked_day is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "package": self.package,
            "version": self.version,
            "day": self.day,
            "requires": [req.to_dict() for req in self.requires],
        }


@dataclass(frozen=True, slots=True)
class AdvisoryEvent:
    """Bi-temporal advisory revision event (`publish`, `amend`, or `withdraw`)."""

    seq: int
    event_day: int
    known_day: int
    kind: str  # "publish" | "amend" | "withdraw"
    ranges: list[VersionRange] | None
    severity: int


@dataclass(slots=True)
class Advisory:
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list[VersionRange]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None
    exploited_known_day: int | None = None
    amended_day: int | None = None
    withdrawn_day: int | None = None
    events: list[AdvisoryEvent] = field(default_factory=list)

    def matches(self, version: ParsedVersion) -> bool:
        if self.withdrawn_day is not None:
            return False
        return any(r.contains(version) for r in self.ranges)

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "ecosystem": self.ecosystem,
            "package": self.package,
            "ranges": [r.to_dict() for r in self.ranges],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
            "amended_day": self.amended_day,
            "withdrawn_day": self.withdrawn_day,
        }


@dataclass(slots=True)
class Exposure:
    """Live open exposure; `fix_by` is computed dynamically from advisory severity."""

    deployment_id: str
    advisory_id: str
    opened_day: int


@dataclass(frozen=True, slots=True)
class ImportedExposureInterval:
    """Historical exposure interval preserved from an imported Stage 3 export (< import_floor_day)."""

    deployment_id: str
    advisory_id: str
    opened_day: int
    closed_day: int | None = None

    def open_at_end_of(self, day: int) -> bool:
        return self.opened_day <= day and (self.closed_day is None or self.closed_day > day)


@dataclass(frozen=True, slots=True)
class DeploymentMetaEntry:
    seq: int
    effective_day: int
    known_day: int
    criticality: int
    windows: list[int]


@dataclass(frozen=True, slots=True)
class DeploymentScanEntry:
    seq: int
    scan_day: int
    known_day: int
    packages: dict[PackageKey, str]


@dataclass(frozen=True, slots=True)
class Freeze:
    deployment_id: str
    from_day: int
    until_day: int
    day: int

    def covers(self, target_day: int) -> bool:
        return self.from_day <= target_day <= self.until_day

    def to_dict(self) -> dict[str, Any]:
        return {
            "deployment_id": self.deployment_id,
            "from": self.from_day,
            "until": self.until_day,
            "day": self.day,
        }


@dataclass(frozen=True, slots=True)
class Acceptance:
    deployment_id: str
    advisory_id: str
    from_day: int
    until_day: int
    known_day: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "deployment_id": self.deployment_id,
            "advisory_id": self.advisory_id,
            "from": self.from_day,
            "until": self.until_day,
        }


@dataclass(frozen=True, slots=True)
class Plan:
    day: int
    slots: int
    upgrades: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "day": self.day,
            "slots": self.slots,
            "upgrades": [dict(u) for u in self.upgrades],
        }


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    caller_id: str
    idempotency_key: str
    method: str
    path: str
    request_body_canonical: str
    status_code: int
    response_body: dict[str, Any]
