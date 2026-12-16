"""Authoritative in-memory state snapshot and secondary indexes (Stage 2)."""

from __future__ import annotations

from dataclasses import dataclass, field

from app.models import (
    Advisory,
    Caller,
    Deployment,
    Exposure,
    Freeze,
    IdempotencyRecord,
    PackageKey,
    Plan,
    Release,
)
from app.versions import ParsedVersion


@dataclass
class StateSnapshot:
    """Authoritative in-memory mirror of persisted SQLite state."""

    highest_accepted_day: int = 0
    teams: set[str] = field(default_factory=set)
    active_tokens: dict[str, Caller] = field(default_factory=dict)
    caller_to_token: dict[str, str] = field(default_factory=dict)
    used_tokens: set[str] = field(default_factory=set)
    deployments: dict[str, Deployment] = field(default_factory=dict)
    releases: dict[tuple[str, str, ParsedVersion], Release] = field(
        default_factory=dict
    )
    releases_by_package: dict[PackageKey, list[Release]] = field(default_factory=dict)
    advisories: dict[str, Advisory] = field(default_factory=dict)
    advisories_by_package: dict[PackageKey, list[str]] = field(default_factory=dict)
    exposures: dict[tuple[str, str], Exposure] = field(default_factory=dict)
    freezes: list[Freeze] = field(default_factory=list)
    freezes_by_deployment: dict[str, list[Freeze]] = field(default_factory=dict)
    plans: dict[int, Plan] = field(default_factory=dict)
    idempotency: dict[tuple[str, str], IdempotencyRecord] = field(default_factory=dict)

    def rebuild_indexes(self) -> None:
        self.caller_to_token = {
            caller.caller_id: tok for tok, caller in self.active_tokens.items()
        }

        rel_by_pkg: dict[PackageKey, list[Release]] = {}
        for rel in self.releases.values():
            rel_by_pkg.setdefault((rel.ecosystem, rel.package), []).append(rel)
        for rels in rel_by_pkg.values():
            rels.sort(key=lambda r: r.parsed)
        self.releases_by_package = rel_by_pkg

        adv_by_pkg: dict[PackageKey, list[str]] = {}
        for adv in self.advisories.values():
            adv_by_pkg.setdefault((adv.ecosystem, adv.package), []).append(
                adv.advisory_id
            )
        for adv_ids in adv_by_pkg.values():
            adv_ids.sort()
        self.advisories_by_package = adv_by_pkg

        frz_by_dep: dict[str, list[Freeze]] = {}
        for frz in self.freezes:
            frz_by_dep.setdefault(frz.deployment_id, []).append(frz)
        self.freezes_by_deployment = frz_by_dep
