"""Dependency graph, top-level `via` tracing, and Stage 3 Rule 3/co-upgrade solver."""

from __future__ import annotations

from bisect import bisect_right
from collections import deque
from typing import Mapping

from app.models import Advisory, PackageKey, Release, VersionRange
from app.versions import ParsedVersion, parse_ecosystem_version


def compute_via_map(
    dep_packages: Mapping[PackageKey, str],
    releases: Mapping[tuple[str, str, ParsedVersion], Release],
    ecosystem: str,
) -> dict[str, list[str]]:
    """Compute top-level `via` package lists for every package in `ecosystem` on a deployment.

    Directed edge u -> v exists iff the release of (ecosystem, u) at the deployment's running
    version lists v in `requires` (regardless of whether v satisfies the range).
    Top-level packages have in-degree 0 among packages the deployment runs in `ecosystem`.
    """
    nodes = [pkg for (eco, pkg) in dep_packages if eco == ecosystem]
    if not nodes:
        return {}
    node_set = set(nodes)
    in_degree: dict[str, int] = {pkg: 0 for pkg in nodes}
    rev_adj: dict[str, list[str]] = {pkg: [] for pkg in nodes}

    for u in nodes:
        ver_str = dep_packages[(ecosystem, u)]
        parsed = parse_ecosystem_version(ecosystem, ver_str)
        if parsed is None:
            continue
        rel = releases.get((ecosystem, u, parsed))
        if rel is None:
            continue
        for req in rel.requires:
            v = req.package
            if v in node_set:
                in_degree[v] += 1
                rev_adj[v].append(u)

    top_level = {pkg for pkg, deg in in_degree.items() if deg == 0}
    result: dict[str, list[str]] = {}
    for target in nodes:
        visited: set[str] = {target}
        queue: deque[str] = deque([target])
        via_hits: list[str] = []
        while queue:
            curr = queue.popleft()
            if curr in top_level:
                via_hits.append(curr)
            for parent in rev_adj[curr]:
                if parent not in visited:
                    visited.add(parent)
                    queue.append(parent)
        via_hits.sort()
        result[target] = via_hits
    return result


def compute_via_for_package(
    dep_packages: Mapping[PackageKey, str],
    releases: Mapping[tuple[str, str, ParsedVersion], Release],
    ecosystem: str,
    target_pkg: str,
) -> list[str]:
    """Compute sorted unique top-level `via` list for one package on a deployment."""
    return compute_via_map(dep_packages, releases, ecosystem).get(target_pkg, [])


def check_deployment_upgrades_rule3(
    ecosystem: str,
    dep_packages: Mapping[PackageKey, str],
    releases: Mapping[tuple[str, str, ParsedVersion], Release],
    upgrades: Mapping[str, Release],
) -> bool:
    """Verify Stage 3 Rule 3 for simultaneous upgrades in one ecosystem on a deployment.

    After applying all upgrades in `upgrades` together:
    - Every requirement OF an upgraded package must hold (required package is run and in range).
    - Every requirement ON an upgraded package (from any package the deployment runs, upgraded
      or untouched, at its post-upgrade version) must hold.
    """
    if not upgrades:
        return True

    after_ver: dict[str, ParsedVersion] = {}
    after_rel: dict[str, Release] = {}
    for (eco, pkg), ver_str in dep_packages.items():
        if eco != ecosystem:
            continue
        if pkg in upgrades:
            rel = upgrades[pkg]
            after_ver[pkg] = rel.parsed
            after_rel[pkg] = rel
        else:
            parsed = parse_ecosystem_version(eco, ver_str)
            if parsed is None:
                return False
            rel_opt = releases.get((eco, pkg, parsed))
            if rel_opt is None:
                return False
            after_ver[pkg] = parsed
            after_rel[pkg] = rel_opt

    # Every requirement OF an upgraded package must hold
    for pkg in upgrades:
        if pkg not in after_rel:
            return False
        for req in after_rel[pkg].requires:
            req_ver = after_ver.get(req.package)
            if req_ver is None or not req.range.contains(req_ver):
                return False

    # Every requirement ON an upgraded package (from any package the deployment runs) must hold
    for pkg, rel in after_rel.items():
        if pkg in upgrades:
            continue  # Already checked above
        for req in rel.requires:
            if req.package in upgrades:
                if not req.range.contains(after_ver[req.package]):
                    return False

    return True


def _extra_slots_for_set(
    ecosystem: str,
    added: Mapping[str, Release],
    shared_buckets: set[tuple[str, str, ParsedVersion]],
) -> int:
    if ecosystem == "plain":
        return len(added)
    new_buckets: set[tuple[str, str, ParsedVersion]] = set()
    for pkg, rel in added.items():
        b = (ecosystem, pkg, rel.parsed)
        if b not in shared_buckets:
            new_buckets.add(b)
    return len(new_buckets)


def _find_violations(
    cur_versions: Mapping[str, ParsedVersion],
    cur_releases: Mapping[str, Release],
    installable_newer: Mapping[str, list[Release]],
    existing: Mapping[str, Release],
    added: Mapping[str, Release],
) -> tuple[bool, list[tuple[str, list[Release]]]]:
    """Return (is_valid, violated_pkg_candidates) for existing U added."""
    upgraded: dict[str, Release] = dict(existing)
    upgraded.update(added)

    after_ver: dict[str, ParsedVersion] = {
        pkg: (upgraded[pkg].parsed if pkg in upgraded else cur_versions[pkg])
        for pkg in cur_versions
    }
    after_rel: dict[str, Release] = {
        pkg: (upgraded[pkg] if pkg in upgraded else cur_releases[pkg])
        for pkg in cur_versions
    }

    needed_ranges: dict[str, list[VersionRange]] = {}
    need_dependent_upgrade: set[str] = set()

    # Check requirements OF upgraded packages
    for u in upgraded:
        for req in after_rel[u].requires:
            v = req.package
            if v not in cur_versions:
                return False, []
            if not req.range.contains(after_ver[v]):
                if v in upgraded:
                    return False, []
                needed_ranges.setdefault(v, []).append(req.range)

    # Check requirements ON upgraded packages from currently un-upgraded packages
    for p in cur_versions:
        if p in upgraded:
            continue
        for req in after_rel[p].requires:
            if req.package in upgraded and not req.range.contains(after_ver[req.package]):
                need_dependent_upgrade.add(p)

    violated_pkgs = set(needed_ranges) | need_dependent_upgrade
    if not violated_pkgs:
        return True, []

    # Pre-index incoming requirements on each unfixed package from already-upgraded packages
    incoming_from_upgraded: dict[str, list[VersionRange]] = {}
    for u in upgraded:
        for req in after_rel[u].requires:
            if req.package in violated_pkgs:
                incoming_from_upgraded.setdefault(req.package, []).append(req.range)

    result: list[tuple[str, list[Release]]] = []
    for w in violated_pkgs:
        cands_raw = installable_newer.get(w)
        if not cands_raw:
            return False, []
        req_ranges = needed_ranges.get(w, [])
        inc_ranges = incoming_from_upgraded.get(w, [])
        filtered: list[Release] = []
        for rel in cands_raw:
            if not all(rng.contains(rel.parsed) for rng in req_ranges):
                continue
            if not all(rng.contains(rel.parsed) for rng in inc_ranges):
                continue
            # All requirements of rel must name packages the deployment runs,
            # and any requirement on an already-upgraded package must already hold.
            ok = True
            for req in rel.requires:
                if req.package not in cur_versions:
                    ok = False
                    break
                if req.package in upgraded and not req.range.contains(after_ver[req.package]):
                    ok = False
                    break
            if ok:
                filtered.append(rel)
        if not filtered:
            return False, []
        result.append((w, filtered))

    # MRV heuristic: branch on package with fewest valid candidates first
    result.sort(key=lambda item: (len(item[1]), item[0]))
    return False, result


def find_min_coordinated_upgrades(
    *,
    ecosystem: str,
    dep_packages: Mapping[PackageKey, str],
    releases: Mapping[tuple[str, str, ParsedVersion], Release],
    releases_by_package: Mapping[PackageKey, list[Release]],
    existing_dep_upgrades: Mapping[str, Release],
    target_pkg: str,
    advisory: Advisory,
    shared_buckets: set[tuple[str, str, ParsedVersion]],
    remaining_slots: int,
    min_size: int = 1,
    max_nodes: int = 8000,
) -> dict[str, Release] | None:
    """Find a minimum-upgrade-count Rule-3-valid set closing `advisory` on `target_pkg`.

    Uses iterative deepening over upgrade set size with MRV branching and slot pruning.
    Returns mapping `{pkg: Release}` for the newly added upgrades (disjoint from
    `existing_dep_upgrades`), or `None` if no valid set fits within `remaining_slots`.
    """
    if target_pkg in existing_dep_upgrades:
        return None

    cur_versions: dict[str, ParsedVersion] = {}
    cur_releases: dict[str, Release] = {}
    for (eco, pkg), ver_str in dep_packages.items():
        if eco != ecosystem:
            continue
        parsed = parse_ecosystem_version(eco, ver_str)
        if parsed is None:
            return None
        rel = releases.get((eco, pkg, parsed))
        if rel is None:
            return None
        cur_versions[pkg] = parsed
        cur_releases[pkg] = rel

    if target_pkg not in cur_versions:
        return None

    installable_newer: dict[str, list[Release]] = {}
    for pkg, cur_p in cur_versions.items():
        if pkg in existing_dep_upgrades:
            continue
        entries = releases_by_package.get((ecosystem, pkg))
        if not entries:
            continue
        idx = bisect_right(entries, cur_p, key=lambda r: r.parsed)
        newer = [r for r in entries[idx:] if not r.is_yanked]
        if newer:
            installable_newer[pkg] = newer

    closing_targets = [
        r for r in installable_newer.get(target_pkg, []) if not advisory.matches(r.parsed)
    ]
    if not closing_targets:
        return None

    max_possible = len(installable_newer)
    if ecosystem == "plain":
        max_possible = min(max_possible, remaining_slots)
    if max_possible < min_size:
        return None

    nodes = 0

    def dfs(added: dict[str, Release], limit: int) -> dict[str, Release] | None:
        nonlocal nodes
        nodes += 1
        if nodes > max_nodes:
            return None

        extra = _extra_slots_for_set(ecosystem, added, shared_buckets)
        if extra > remaining_slots:
            return None

        is_valid, violations = _find_violations(
            cur_versions, cur_releases, installable_newer, existing_dep_upgrades, added
        )
        if is_valid:
            return dict(added)
        if not violations:
            return None

        # Lower bound: every currently violated package needs its own upgrade
        if len(added) + len(violations) > limit:
            return None
        if ecosystem == "plain" and len(added) + len(violations) > remaining_slots:
            return None

        next_pkg, cands = violations[0]
        for rel in cands:
            added[next_pkg] = rel
            sol = dfs(added, limit)
            if sol is not None:
                return sol
            del added[next_pkg]
        return None

    for limit in range(min_size, max_possible + 1):
        for target_rel in closing_targets:
            sol = dfs({target_pkg: target_rel}, limit)
            if sol is not None:
                return sol
            if nodes > max_nodes:
                return None
    return None
