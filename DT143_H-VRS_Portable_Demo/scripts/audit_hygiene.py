"""Phase 6 Hygiene Audit script for DT143 (H-VRS).

Scans tracked repository files (.py, .json, .yaml, .yml, .md, .html, .txt)
for secrets, API keys, private keys, PII, and local absolute filesystem paths.
Also verifies that configs/scoring_config.json preserves its locked SHA-256 digest.
Outputs relative-path report to evidence/qa_logs/phase6_hygiene_audit.json.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_SCORING_SHA256 = (
    "57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7"
)

SCAN_EXTENSIONS = {".py", ".json", ".yaml", ".yml", ".md", ".html", ".txt"}
EXCLUDE_DIRS = {
    ".venv",
    ".git",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "node_modules",
}
EXCLUDE_REL_PREFIXES = (
    "data/raw/",
    "data/cross_dataset/external/",
    "data/cross_dataset/lockfiles/",
)
SELF_REPORT_REL = "evidence/qa_logs/phase6_hygiene_audit.json"

# Build patterns via concatenation so this script does not match its own literals.
WIN_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_/:])([A-Za-z]:" + r"[\\/][^\s\"'<>|`]+)")
UNIX_USER_PATH_RE = re.compile(r"(/(?:Users|home)" + r"/[A-Za-z0-9._-]+)")
FILE_URI_RE = re.compile(r"(file" + r":///)")

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key_header", re.compile(r"-----BEGIN " + r"(?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_" + r"[A-Za-z0-9]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza" + r"[0-9A-Za-z\-_]{30,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA" + r"[0-9A-Z]{16}\b")),
    ("openai_like_key", re.compile(r"\bsk-" + r"[A-Za-z0-9]{24,}\b")),
    ("bearer_literal", re.compile(r"Authorization[\"']?\s*[:=]\s*[\"']Bearer\s+[A-Za-z0-9._\-]{16,}[\"']")),
    ("nvd_api_key_literal", re.compile(r"NVD_API_KEY\s*=\s*[\"'][A-Za-z0-9\-]{12,}[\"']")),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
EMAIL_ALLOW_DOMAINS = {"example.com", "example.org", "anchore.com", "nist.gov"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def should_skip(rel_posix: str, path: Path) -> bool:
    for part in path.relative_to(PROJECT_ROOT).parts:
        if part in EXCLUDE_DIRS:
            return True
    for prefix in EXCLUDE_REL_PREFIXES:
        if rel_posix.startswith(prefix):
            return True
    if rel_posix == SELF_REPORT_REL:
        return True
    return False


def scan_repository() -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    scanned_files = 0
    env_files_found: list[str] = []
    sbom_upstream_emails = 0
    sbom_container_file_uris = 0
    sbom_upstream_build_paths = 0

    for path in sorted(PROJECT_ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel_posix = path.relative_to(PROJECT_ROOT).as_posix()
        if should_skip(rel_posix, path):
            continue

        if path.name == ".env" or (path.name.startswith(".env.") and path.name != ".env.example"):
            env_files_found.append(rel_posix)
            # Only flag if outside root or check gitignore handling separately
            if "/" in rel_posix:
                findings.append(
                    {
                        "file": rel_posix,
                        "line": 0,
                        "category": "env_file",
                        "detail": f"Unexpected dotenv file in subdirectory: {rel_posix}",
                    }
                )
            continue

        if path.suffix.lower() not in SCAN_EXTENSIONS:
            continue

        scanned_files += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            findings.append(
                {
                    "file": rel_posix,
                    "line": 0,
                    "category": "read_error",
                    "detail": str(exc),
                }
            )
            continue

        is_immutable_sbom = (
            rel_posix.startswith("data/sboms/") or rel_posix.startswith("data/cross_dataset/sboms/")
        ) and rel_posix.endswith(".syft.json")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for match in WIN_ABS_PATH_RE.finditer(line):
                val = match.group(1)[:120]
                if is_immutable_sbom and not (
                    val.lower().startswith(("f" + ":\\", "f" + ":/")) or "Admin" in val
                ):
                    sbom_upstream_build_paths += 1
                    continue
                findings.append(
                    {
                        "file": rel_posix,
                        "line": lineno,
                        "category": "absolute_path_windows",
                        "detail": val,
                    }
                )
            for match in UNIX_USER_PATH_RE.finditer(line):
                val = match.group(1)[:120]
                if is_immutable_sbom and "Admin" not in val:
                    sbom_upstream_build_paths += 1
                    continue
                findings.append(
                    {
                        "file": rel_posix,
                        "line": lineno,
                        "category": "absolute_path_unix_user",
                        "detail": val,
                    }
                )
            for match in FILE_URI_RE.finditer(line):
                # Upstream container metadata inside Syft SBOMs can contain container-internal URIs.
                host_uri_pat = "file" + ":///([A-Za-z]:|Users/Admin|home/Admin)"
                if is_immutable_sbom and not re.search(host_uri_pat, line[match.start():match.start() + 50]):
                    sbom_container_file_uris += 1
                else:
                    findings.append(
                        {
                            "file": rel_posix,
                            "line": lineno,
                            "category": "file_uri",
                            "detail": match.group(1),
                        }
                    )
            for label, pat in SECRET_PATTERNS:
                if pat.search(line):
                    findings.append(
                        {
                            "file": rel_posix,
                            "line": lineno,
                            "category": f"secret_{label}",
                            "detail": f"Matched pattern {label}",
                        }
                    )
            for match in EMAIL_RE.finditer(line):
                if is_immutable_sbom:
                    sbom_upstream_emails += 1
                    continue
                email = match.group(0)
                domain = email.split("@", 1)[1].lower()
                if domain not in EMAIL_ALLOW_DOMAINS:
                    findings.append(
                        {
                            "file": rel_posix,
                            "line": lineno,
                            "category": "pii_email",
                            "detail": email,
                        }
                    )

    scoring_cfg = PROJECT_ROOT / "configs" / "scoring_config.json"
    actual_sha = sha256_file(scoring_cfg) if scoring_cfg.exists() else "MISSING"
    config_lock_ok = actual_sha == EXPECTED_SCORING_SHA256

    gitignore_path = PROJECT_ROOT / ".gitignore"
    gitignore_text = (
        gitignore_path.read_text(encoding="utf-8", errors="replace")
        if gitignore_path.exists()
        else ""
    )
    gitignore_blocks_env = ".env" in gitignore_text.splitlines()

    report: dict[str, Any] = {
        "schema_version": "1.0.0",
        "audited_at_utc": datetime.now(timezone.utc).isoformat(),
        "scanned_extensions": sorted(SCAN_EXTENSIONS),
        "excluded_dirs": sorted(EXCLUDE_DIRS),
        "excluded_prefixes": list(EXCLUDE_REL_PREFIXES),
        "scanned_files_count": scanned_files,
        "env_files_detected_outside_ignore": [
            p for p in env_files_found if "/" in p
        ],
        "root_env_present": ".env" in env_files_found,
        "gitignore_blocks_env": gitignore_blocks_env,
        "scoring_config_sha256": actual_sha,
        "scoring_config_expected_sha256": EXPECTED_SCORING_SHA256,
        "scoring_config_lock_intact": config_lock_ok,
        "immutable_upstream_sbom_notes": {
            "upstream_package_maintainer_emails": sbom_upstream_emails,
            "container_internal_file_uris": sbom_container_file_uris,
            "container_upstream_build_paths": sbom_upstream_build_paths,
        },
        "violations_count": len(findings),
        "violations": findings,
        "status": "PASS" if (len(findings) == 0 and config_lock_ok and gitignore_blocks_env) else "FAIL",
    }
    return report


def main() -> int:
    report = scan_repository()
    out_path = PROJECT_ROOT / "evidence" / "qa_logs" / "phase6_hygiene_audit.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"Hygiene Audit: status={report['status']} | "
        f"scanned={report['scanned_files_count']} | "
        f"violations={report['violations_count']} | "
        f"config_lock_intact={report['scoring_config_lock_intact']}"
    )
    if report["violations"]:
        for v in report["violations"][:20]:
            print(f"  - [{v['category']}] {v['file']}:{v['line']} -> {v['detail']}")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
