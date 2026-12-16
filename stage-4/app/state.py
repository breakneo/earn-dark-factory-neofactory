"""Authoritative in-memory state snapshot and secondary indexes (Stage 4)."""

from __future__ import annotations

from dataclasses import dataclass, field

from app.models import (
    Acceptance,
    Advisory,
    Caller,
    Deployment,
    DeploymentMetaEntry,
    DeploymentScanEntry,
    Exposure,
    Freeze,
    IdempotencyRecord,
    ImportedExposureInterval,
    PackageKey,
    Plan,
    Release,
)
from app.versions import ParsedVersion


@dataclass
class StateSnapshot:
    """Authoritative in-memory mirror of persisted SQLite state."""

    highest_accepted_day: int = 0
    min_as_of_day: int = 0
    min_known_day: int = 0
    import_floor_day: int = 0
    has_import_floor: bool = False
    next_seq: int = 1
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
    deployment_meta_history: dict[str, list[DeploymentMetaEntry]] = field(
        default_factory=dict
    )
    deployment_scan_history: dict[str, list[DeploymentScanEntry]] = field(
        default_factory=dict
    )
    # Seeds preserved from an imported Stage 1/2/3 document at import_floor_day
    imported_open_at_floor: dict[tuple[str, str], int] = field(default_factory=dict)
    imported_dep_packages: dict[str, dict[PackageKey, str]] = field(default_factory=dict)
    imported_exposure_history: list[ImportedExposureInterval] = field(
        default_factory=list
    )
    freezes: list[Freeze] = field(default_factory=list)
    freezes_by_deployment: dict[str, list[Freeze]] = field(default_factory=dict)
    acceptances: list[Acceptance] = field(default_factory=list)
    acceptances_by_key: dict[tuple[str, str], list[Acceptance]] = field(
        default_factory=dict
    )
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

        acc_by_key: dict[tuple[str, str], list[Acceptance]] = {}
        for acc in self.acceptances:
            acc_by_key.setdefault((acc.deployment_id, acc.advisory_id), []).append(acc)
        self.acceptances_by_key = acc_by_key

        max_seq = 0
        for adv in self.advisories.values():
            for ev in adv.events:
                if ev.seq > max_seq:
                    max_seq = ev.seq
        for entries in self.deployment_meta_history.values():
            for m in entries:
                if m.seq > max_seq:
                    max_seq = m.seq
        for entries in self.deployment_scan_history.values():
            for s in entries:
                if s.seq > max_seq:
                    max_seq = s.seq
        self.next_seq = max(self.next_seq, max_seq + 1)
