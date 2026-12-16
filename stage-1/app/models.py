"""Domain primitives, version/range math, SLA/weight rules, and state models."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

PACKAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z", re.ASCII)
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z", re.ASCII)
VERSION_RE = re.compile(
    r"\A(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\Z",
    re.ASCII,
)

VersionTuple = tuple[int, int, int]


def is_valid_package(value: Any) -> bool:
    return isinstance(value, str) and PACKAGE_RE.fullmatch(value) is not None


def is_valid_id(value: Any) -> bool:
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def parse_version(value: Any) -> VersionTuple | None:
    """Parse MAJOR.MINOR.PATCH string into a comparable 3-int tuple, or None."""
    if not isinstance(value, str) or VERSION_RE.fullmatch(value) is None:
        return None
    major, minor, patch = value.split(".")
    return (int(major), int(minor), int(patch))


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
    exploited_day: int | None,
    fix_by: int,
    day: int,
) -> int:
    """Compute exact integer exposure weight on a given day (§11)."""
    exploited_mult = 10 if (exploited_day is not None and exploited_day <= day) else 1
    overdue_mult = 5 if day > fix_by else 1
    return criticality * severity * exploited_mult * overdue_mult


@dataclass(frozen=True, slots=True)
class VersionRange:
    introduced: str | None
    fixed: str | None
    introduced_tuple: VersionTuple | None = field(repr=False)
    fixed_tuple: VersionTuple | None = field(repr=False)

    @classmethod
    def from_raw(cls, introduced: str | None, fixed: str | None) -> VersionRange:
        intro_t = parse_version(introduced) if introduced is not None else None
        fixed_t = parse_version(fixed) if fixed is not None else None
        return cls(
            introduced=introduced,
            fixed=fixed,
            introduced_tuple=intro_t,
            fixed_tuple=fixed_t,
        )

    def contains_tuple(self, version: VersionTuple) -> bool:
        if self.introduced_tuple is not None and version < self.introduced_tuple:
            return False
        if self.fixed_tuple is not None and version >= self.fixed_tuple:
            return False
        return True

    def to_dict(self) -> dict[str, str | None]:
        return {"introduced": self.introduced, "fixed": self.fixed}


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
    packages: dict[str, str] = field(default_factory=dict)  # package -> version str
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
                {"package": pkg, "version": self.packages[pkg]}
                for pkg in sorted(self.packages)
            ],
            "last_scan_day": self.last_scan_day,
        }


@dataclass(frozen=True, slots=True)
class Release:
    package: str
    version: str
    version_tuple: VersionTuple
    day: int

    def to_dict(self) -> dict[str, Any]:
        return {"package": self.package, "version": self.version, "day": self.day}


@dataclass(slots=True)
class Advisory:
    advisory_id: str
    package: str
    ranges: list[VersionRange]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None

    def matches_tuple(self, version: VersionTuple) -> bool:
        return any(r.contains_tuple(version) for r in self.ranges)

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "package": self.package,
            "ranges": [r.to_dict() for r in self.ranges],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


@dataclass(slots=True)
class Exposure:
    deployment_id: str
    advisory_id: str
    opened_day: int
    fix_by: int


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
