"""Multi-ecosystem version parsing, validation, equivalence, and total ordering (Stage 2)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering
from typing import Any

ECOSYSTEMS: tuple[str, ...] = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET: frozenset[str] = frozenset(ECOSYSTEMS)
MAX_VERSION_LEN = 64

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN_RE = re.compile(rf"\A({_NUM})\.({_NUM})\.({_NUM})\Z", re.ASCII)
_WREN_RE = re.compile(
    rf"\A({_NUM})\.({_NUM})\.({_NUM})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z",
    re.ASCII,
)
_DIGITS_ONLY_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)
_NUM_EXACT_RE = re.compile(rf"\A{_NUM}\Z", re.ASCII)

_HERON_RE = re.compile(
    rf"\A(?:(?P<epoch>{_NUM})!)?"
    rf"(?P<rel>{_NUM}(?:\.{_NUM}){{0,4}})"
    rf"(?:(?P<kind>a|b|rc|\.post|\.dev)(?P<snum>{_NUM}))?\Z",
    re.ASCII,
)
_HERON_SUFFIX_RANK: dict[str | None, int] = {
    ".dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    None: 4,
    ".post": 5,
}

_CRANE_RE = re.compile(
    rf"\A(?:(?P<epoch>{_NUM}):)?"
    r"(?P<up>[0-9][0-9A-Za-z.+~]*)"
    r"(?:-(?P<rev>[0-9A-Za-z.+~]+))?\Z",
    re.ASCII,
)
_CRANE_TOKEN_RE = re.compile(r"([^0-9]*)([0-9]*)", re.ASCII)


def _crane_char_rank(ch: str) -> int:
    if ch == "~":
        return 0
    if ch == ".":
        return 200
    if ch == "+":
        return 201
    # Letters A-Z (65..90) and a-z (97..122) sit between end-of-run (1) and '.' (200)
    return ord(ch)


def _cmp_crane_nondigit(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    n = max(la, lb)
    for i in range(n):
        ra = _crane_char_rank(a[i]) if i < la else 1
        rb = _crane_char_rank(b[i]) if i < lb else 1
        if ra != rb:
            return -1 if ra < rb else 1
    return 0


def _parse_crane_part(part: str) -> tuple[tuple[str, int], ...] | None:
    """Split a crane upstream or revision part into normalized (non_digit, digit) pairs."""
    pairs: list[tuple[str, int]] = []
    pos = 0
    length = len(part)
    while pos < length:
        m = _CRANE_TOKEN_RE.match(part, pos)
        assert m is not None
        nd, dg = m.group(1), m.group(2)
        if not nd and not dg:
            break
        if len(dg) > 9:
            return None
        pairs.append((nd, int(dg) if dg else 0))
        pos = m.end()
    # Strip trailing ("", 0) pairs so canonical equality matches comparator equality exactly
    while pairs and pairs[-1] == ("", 0):
        pairs.pop()
    return tuple(pairs)


def _cmp_crane_parts(
    a: tuple[tuple[str, int], ...], b: tuple[tuple[str, int], ...]
) -> int:
    la, lb = len(a), len(b)
    n = max(la, lb)
    for i in range(n):
        nda, da = a[i] if i < la else ("", 0)
        ndb, db = b[i] if i < lb else ("", 0)
        c = _cmp_crane_nondigit(nda, ndb)
        if c != 0:
            return c
        if da != db:
            return -1 if da < db else 1
    return 0


@total_ordering
@dataclass(frozen=True, slots=True)
class ParsedVersion:
    """Hashable, canonically comparable version value scoped to one ecosystem."""

    ecosystem: str
    key: Any

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ParsedVersion):
            return NotImplemented
        return self.ecosystem == other.ecosystem and self.key == other.key

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, ParsedVersion):
            return NotImplemented
        if self.ecosystem != other.ecosystem:
            raise TypeError(
                f"Cannot compare versions across ecosystems: {self.ecosystem} vs {other.ecosystem}"
            )
        if self.ecosystem == "crane":
            ea, upa, reva = self.key
            eb, upb, revb = other.key
            if ea != eb:
                return ea < eb
            cu = _cmp_crane_parts(upa, upb)
            if cu != 0:
                return cu < 0
            return _cmp_crane_parts(reva, revb) < 0
        return self.key < other.key


def is_valid_ecosystem(value: Any) -> bool:
    return isinstance(value, str) and value in ECOSYSTEM_SET


def parse_ecosystem_version(ecosystem: str, value: Any) -> ParsedVersion | None:
    """Validate and parse a version string for the given ecosystem, or return None."""
    if not isinstance(value, str) or not (1 <= len(value) <= MAX_VERSION_LEN):
        return None

    if ecosystem == "plain":
        m = _PLAIN_RE.fullmatch(value)
        if m is None:
            return None
        return ParsedVersion("plain", (int(m.group(1)), int(m.group(2)), int(m.group(3))))

    if ecosystem == "wren":
        m = _WREN_RE.fullmatch(value)
        if m is None:
            return None
        core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        raw_pre = m.group(4)
        if raw_pre is None:
            return ParsedVersion("wren", (core, 1, ()))
        pre_items: list[tuple[int, int | str]] = []
        for ident in raw_pre.split("."):
            if _DIGITS_ONLY_RE.fullmatch(ident) is not None:
                if _NUM_EXACT_RE.fullmatch(ident) is None:
                    return None
                # Stage 2 wren rule: numeric identifier (tag 1) is NEWER than alphanumeric (tag 0)
                pre_items.append((1, int(ident)))
            else:
                pre_items.append((0, ident))
        # Build metadata (group 5) is validated by regex and ignored for order/equality
        return ParsedVersion("wren", (core, 0, tuple(pre_items)))

    if ecosystem == "heron":
        m = _HERON_RE.fullmatch(value)
        if m is None:
            return None
        epoch = int(m.group("epoch")) if m.group("epoch") is not None else 0
        parts = [int(p) for p in m.group("rel").split(".")]
        while len(parts) < 5:
            parts.append(0)
        kind = m.group("kind")
        snum = int(m.group("snum")) if m.group("snum") is not None else 0
        return ParsedVersion(
            "heron",
            (epoch, tuple(parts), _HERON_SUFFIX_RANK[kind], snum),
        )

    if ecosystem == "crane":
        m = _CRANE_RE.fullmatch(value)
        if m is None:
            return None
        epoch = int(m.group("epoch")) if m.group("epoch") is not None else 0
        up_norm = _parse_crane_part(m.group("up"))
        if up_norm is None:
            return None
        raw_rev = m.group("rev")
        if raw_rev is None:
            rev_norm: tuple[tuple[str, int], ...] = ()
        else:
            rev_norm_opt = _parse_crane_part(raw_rev)
            if rev_norm_opt is None:
                return None
            rev_norm = rev_norm_opt
        return ParsedVersion("crane", (epoch, up_norm, rev_norm))

    return None
