"""Offline deterministic dependency vulnerability auditor for Python manifests."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from crs_forge.models.agent_messages import SeverityLevel, VulnerabilityFinding


@dataclass(frozen=True)
class PackageAdvisory:
    """Structured security advisory for a vulnerable dependency version range."""

    package_name: str
    advisory_id: str
    cwe_id: str
    severity: SeverityLevel
    fixed_version: str
    summary: str


DEFAULT_ADVISORIES: tuple[PackageAdvisory, ...] = (
    PackageAdvisory(
        package_name="pyyaml",
        advisory_id="CVE-2020-14343",
        cwe_id="CWE-502",
        severity=SeverityLevel.CRITICAL,
        fixed_version="5.4.0",
        summary="PyYAML < 5.4.0 allows arbitrary code execution via FullLoader on untrusted YAML.",
    ),
    PackageAdvisory(
        package_name="urllib3",
        advisory_id="CVE-2023-45803",
        cwe_id="CWE-200",
        severity=SeverityLevel.MEDIUM,
        fixed_version="2.0.7",
        summary="urllib3 < 2.0.7 fails to strip Cookie/Authorization headers on cross-origin redirects.",
    ),
    PackageAdvisory(
        package_name="requests",
        advisory_id="CVE-2024-35195",
        cwe_id="CWE-295",
        severity=SeverityLevel.MEDIUM,
        fixed_version="2.32.0",
        summary="requests < 2.32.0 may reuse Session TLS verification settings across mismatched verify=False calls.",
    ),
    PackageAdvisory(
        package_name="jinja2",
        advisory_id="CVE-2024-34064",
        cwe_id="CWE-79",
        severity=SeverityLevel.MEDIUM,
        fixed_version="3.1.4",
        summary="Jinja2 < 3.1.4 xmlattr filter accepts keys containing spaces allowing HTML attribute injection.",
    ),
    PackageAdvisory(
        package_name="cryptography",
        advisory_id="CVE-2024-26130",
        cwe_id="CWE-476",
        severity=SeverityLevel.HIGH,
        fixed_version="42.0.4",
        summary="cryptography < 42.0.4 allows NULL pointer dereference when loading malformed PKCS#12 payloads.",
    ),
    PackageAdvisory(
        package_name="pillow",
        advisory_id="CVE-2024-28219",
        cwe_id="CWE-120",
        severity=SeverityLevel.HIGH,
        fixed_version="10.3.0",
        summary="Pillow < 10.3.0 contains a buffer overflow in _imagingcms.c.",
    ),
)

_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(==|===|~=)\s*([0-9]+(?:\.[0-9]+)*)"
)


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _parse_version_tuple(version_str: str) -> tuple[int, ...]:
    parts = [int(part) for part in version_str.strip().split(".") if part.isdigit()]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _is_version_vulnerable(installed_version: str, fixed_version: str) -> bool:
    return _parse_version_tuple(installed_version) < _parse_version_tuple(fixed_version)


class DependencyAuditor:
    """Audits pinned dependencies in requirements.txt against known security advisories."""

    def __init__(self, advisories: Sequence[PackageAdvisory] = DEFAULT_ADVISORIES) -> None:
        self._advisories_by_pkg: dict[str, list[PackageAdvisory]] = {}
        for adv in advisories:
            norm = _normalize_pkg_name(adv.package_name)
            self._advisories_by_pkg.setdefault(norm, []).append(adv)

    def audit_requirements_text(
        self,
        *,
        manifest_path: str,
        requirements_text: str,
        correlation_id: str,
    ) -> list[VulnerabilityFinding]:
        findings: list[VulnerabilityFinding] = []

        for line_no, raw_line in enumerate(requirements_text.splitlines(), start=1):
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue

            match = _REQ_LINE_RE.match(stripped)
            if not match:
                continue

            pkg_norm = _normalize_pkg_name(match.group(1))
            installed_ver = match.group(3)

            for adv in self._advisories_by_pkg.get(pkg_norm, []):
                if _is_version_vulnerable(installed_ver, adv.fixed_version):
                    idx = len(findings) + 1
                    findings.append(
                        VulnerabilityFinding(
                            finding_id=f"{correlation_id}-DEP-{idx:03d}",
                            cwe_id=adv.cwe_id,
                            severity=adv.severity,
                            file_path=manifest_path,
                            line_start=line_no,
                            line_end=line_no,
                            summary=(
                                f"{adv.advisory_id}: {pkg_norm}=={installed_ver} is vulnerable "
                                f"(upgrade to >={adv.fixed_version}). {adv.summary}"
                            ),
                            evidence_snippet=stripped[:256],
                            confidence=0.99,
                        )
                    )

        return findings

    def audit_file(
        self,
        *,
        manifest_path: str | Path,
        correlation_id: str,
    ) -> list[VulnerabilityFinding]:
        path = Path(manifest_path)
        if not path.is_file():
            raise FileNotFoundError(f"Dependency manifest not found: {path}")
        content = path.read_text(encoding="utf-8", errors="replace")
        return self.audit_requirements_text(
            manifest_path=path.as_posix(),
            requirements_text=content,
            correlation_id=correlation_id,
        )
