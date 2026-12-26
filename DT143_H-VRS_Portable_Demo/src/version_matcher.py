"""Defensive multi-ecosystem version normalization and NVD CPE range matcher."""

from __future__ import annotations

import re
from dataclasses import dataclass

_EPOCH_RE = re.compile(r"^(\d+):(.+)$")
_DISTRO_SUFFIX_RE = re.compile(
    r"(?:\+deb\d+u\d+|~deb\d+u\d+|-deb\d+u\d+|\+dfsg\d*|~dfsg\d*|"
    r"\+really.*|\.el\d+(?:_\d+)?(?:\.\d+)?|-r\d+|"
    r"-ubuntu\d+(?:\.\d+)*|\+ubuntu\d+(?:\.\d+)*)$",
    re.IGNORECASE,
)
_DEBIAN_REV_RE = re.compile(r"^([0-9][A-Za-z0-9.+~]*?)-(\d+(?:\.\d+)*)$")
_PRERELEASE_WORDS = {"alpha", "a", "beta", "b", "rc", "pre", "dev", "snapshot", "m"}
_TOKEN_RE = re.compile(r"(\d+|[A-Za-z]+)")


@dataclass(frozen=True)
class CPEMatchRule:
    """Single NVD cpeMatch vulnerability criterion."""

    cve_id: str
    cpe_vendor: str
    cpe_product: str
    cpe_version: str
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None


def parse_cpe23(cpe_str: str) -> tuple[str, str, str, str]:
    """Extract (part, vendor, product, version) from a CPE 2.3 formatted string."""
    if not cpe_str or not isinstance(cpe_str, str):
        return "", "", "", ""
    parts = re.split(r"(?<!\\):", cpe_str.strip())
    if len(parts) >= 6 and parts[0] == "cpe" and parts[1] == "2.3":
        unescape = lambda s: s.replace("\\:", ":").replace("\\+", "+").lower()
        return unescape(parts[2]), unescape(parts[3]), unescape(parts[4]), unescape(parts[5])
    return "", "", "", ""


def normalize_version(raw_version: str) -> str:
    """Normalize Go/SemVer/Debian/Alpine/RPM version strings while handling weird inputs safely.

    Strips leading 'v' prefix, Debian/RPM epoch ('1:'), and controlled distro patch suffixes
    (e.g., '+deb12u1', '-r0', '.el9', '~dfsg'). Never raises on malformed strings.
    """
    if not raw_version or not isinstance(raw_version, str):
        return ""
    s = raw_version.strip()
    if s in {"*", "-", ""}:
        return ""

    # Strip build metadata (+git..., +incompatible) except keep +deb handled below
    if "+incompatible" in s:
        s = s.replace("+incompatible", "")

    # Strip Debian/RPM epoch prefix (e.g. '1:1.2.3-4' -> '1.2.3-4')
    m_ep = _EPOCH_RE.match(s)
    if m_ep:
        s = m_ep.group(2)

    # Strip leading 'v' in SemVer/Go tags (e.g. 'v1.22.5' -> '1.22.5')
    if len(s) > 1 and s[0] in ("v", "V") and s[1].isdigit():
        s = s[1:]

    # Iteratively strip controlled distro suffixes (e.g., '+deb12u1', '-r0', '.el9')
    for _ in range(3):
        updated = _DISTRO_SUFFIX_RE.sub("", s)
        if updated == s:
            break
        s = updated

    # Strip pure numeric Debian/RPM revision suffix (e.g. '1.24.0-2' -> '1.24.0')
    # without stripping SemVer pre-releases ('1.24.0-rc1')
    m_rev = _DEBIAN_REV_RE.match(s)
    if m_rev and not any(w in s.lower() for w in ("-alpha", "-beta", "-rc", "-pre", "-dev")):
        s = m_rev.group(1)

    return s.strip().lower()


def _tokenize_version(norm_ver: str) -> list[tuple[int, int | str]]:
    """Convert normalized version string into comparable typed tokens.

    Tuple tag semantics (smaller sorts earlier):
      0 = pre-release alpha word (e.g. 'rc', 'beta', 'alpha')
      1 = numeric segment
      2 = post/patch letter suffix (e.g., OpenSSL '1.1.1w' -> 'w')
    """
    if not norm_ver:
        return []
    tokens: list[tuple[int, int | str]] = []
    for raw_tok in _TOKEN_RE.findall(norm_ver):
        if raw_tok.isdigit():
            tokens.append((1, int(raw_tok)))
        else:
            low = raw_tok.lower()
            if low in _PRERELEASE_WORDS:
                tokens.append((0, low))
            else:
                tokens.append((2, low))
    return tokens


def compare_versions(ver_a: str, ver_b: str) -> int | None:
    """Compare two version strings after normalization.

    Returns:
        -1 if ver_a < ver_b, 0 if equal, 1 if ver_a > ver_b, or None if incomparable.
    """
    na = normalize_version(ver_a)
    nb = normalize_version(ver_b)
    if not na or not nb:
        return None
    if na == nb:
        return 0

    ta = _tokenize_version(na)
    tb = _tokenize_version(nb)
    if not ta or not tb:
        return None

    max_len = max(len(ta), len(tb))
    for idx in range(max_len):
        if idx >= len(ta):
            # Missing trailing token: if other side starts with pre-release tag (0, ...),
            # release 1.0.0 > 1.0.0-rc1
            next_b = tb[idx]
            return 1 if next_b[0] == 0 else (-1 if next_b != (1, 0) else 0)
        if idx >= len(tb):
            next_a = ta[idx]
            return -1 if next_a[0] == 0 else (1 if next_a != (1, 0) else 0)

        tag_a, val_a = ta[idx]
        tag_b, val_b = tb[idx]
        if tag_a != tag_b:
            return -1 if tag_a < tag_b else 1
        if val_a != val_b:
            return -1 if val_a < val_b else 1  # type: ignore[operator]
    return 0


def matches_cpe_rule(pkg_version: str, rule: CPEMatchRule) -> bool:
    """Evaluate whether a normalized package version matches an NVD cpeMatch criterion.

    Logic:
      - If version range bounds exist, all non-empty bounds must hold.
      - Otherwise, matches only when rule.cpe_version is concrete (not '*', '-', '')
        and compares equal to pkg_version.
    """
    norm_pkg = normalize_version(pkg_version)
    if not norm_pkg:
        return False

    has_bounds = any(
        bool(b and str(b).strip())
        for b in (
            rule.version_start_including,
            rule.version_start_excluding,
            rule.version_end_including,
            rule.version_end_excluding,
        )
    )

    if not has_bounds:
        cpe_ver = (rule.cpe_version or "").strip()
        if cpe_ver in {"", "*", "-"}:
            return False
        cmp_res = compare_versions(norm_pkg, cpe_ver)
        return cmp_res == 0

    if rule.version_start_including:
        cmp_res = compare_versions(norm_pkg, rule.version_start_including)
        if cmp_res is None or cmp_res < 0:
            return False
    if rule.version_start_excluding:
        cmp_res = compare_versions(norm_pkg, rule.version_start_excluding)
        if cmp_res is None or cmp_res <= 0:
            return False
    if rule.version_end_including:
        cmp_res = compare_versions(norm_pkg, rule.version_end_including)
        if cmp_res is None or cmp_res > 0:
            return False
    if rule.version_end_excluding:
        cmp_res = compare_versions(norm_pkg, rule.version_end_excluding)
        if cmp_res is None or cmp_res >= 0:
            return False

    return True
