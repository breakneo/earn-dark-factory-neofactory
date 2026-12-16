"""Authoritative in-memory state snapshot and secondary indexes."""

from __future__ import annotations

from dataclasses import dataclass, field

from app.models import (
    Advisory,
    Caller,
    Deployment,
    Exposure,
    IdempotencyRecord,
    Plan,
    Release,
    VersionTuple,
)


@dataclass
class StateSnapshot:
    """Authoritative in-memory mirror of persisted SQLite state."""

    highest_accepted_day: int = 0
    teams: set[str] = field(default_factory=set)
    active_tokens: dict[str, Caller] = field(default_factory=dict)
    caller_to_token: dict[str, str] = field(default_factory=dict)
    used_tokens: set[str] = field(default_factory=set)
    deployments: dict[str, Deployment] = field(default_factory=dict)
    releases: dict[tuple[str, str], Release] = field(default_factory=dict)
    releases_by_package: dict[str, list[tuple[VersionTuple, str]]] = field(
        default_factory=dict
    )
    advisories: dict[str, Advisory] = field(default_factory=dict)
    advisories_by_package: dict[str, list[str]] = field(default_factory=dict)
    exposures: dict[tuple[str, str], Exposure] = field(default_factory=dict)
    plans: dict[int, Plan] = field(default_factory=dict)
    idempotency: dict[tuple[str, str], IdempotencyRecord] = field(default_factory=dict)

    def rebuild_indexes(self) -> None:
        self.caller_to_token = {
            caller.caller_id: tok for tok, caller in self.active_tokens.items()
        }
        rel_by_pkg: dict[str, list[tuple[VersionTuple, str]]] = {}
        for rel in self.releases.values():
            rel_by_pkg.setdefault(rel.package, []).append((rel.version_tuple, rel.version))
        for versions in rel_by_pkg.values():
            versions.sort(key=lambda item: item[0])
        self.releases_by_package = rel_by_pkg

        adv_by_pkg: dict[str, list[str]] = {}
        for adv in self.advisories.values():
            adv_by_pkg.setdefault(adv.package, []).append(adv.advisory_id)
        for adv_ids in adv_by_pkg.values():
            adv_ids.sort()
        self.advisories_by_package = adv_by_pkg
