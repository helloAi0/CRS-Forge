"""Deterministic unified .patch bundle and SHA-256 manifest exporter for verified patches."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence


@dataclass(frozen=True)
class PatchBundleManifest:
    """Cryptographically hashed unified patch bundle ready for git apply / CI handoff."""

    correlation_id: str
    project_id: str
    operator_id: str
    verified_patch_count: int
    skipped_unverified_count: int
    bundle_sha256: str
    included_patches: list[dict[str, Any]] = field(default_factory=list)
    unified_patch_bundle: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "project_id": self.project_id,
            "operator_id": self.operator_id,
            "verified_patch_count": self.verified_patch_count,
            "skipped_unverified_count": self.skipped_unverified_count,
            "bundle_sha256": self.bundle_sha256,
            "included_patches": self.included_patches,
            "unified_patch_bundle": self.unified_patch_bundle,
        }


def build_verified_patch_bundle(
    *,
    correlation_id: str,
    project_id: str,
    operator_id: str,
    staged_patches: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]] = (),
    include_unverified: bool = False,
) -> PatchBundleManifest:
    """
    Constructs a deterministic git-apply compatible .patch bundle containing only
    sandbox-verified patches (unless include_unverified=True is explicitly requested).
    """
    findings_by_id: dict[str, Mapping[str, Any]] = {}
    for f in findings:
        fid = str(f.get("finding_id", ""))
        if fid:
            findings_by_id[fid] = f

    included: list[dict[str, Any]] = []
    skipped_unverified = 0
    blocks: list[str] = [
        "# ============================================================================",
        f"# CRS-Forge Verified Patch Bundle | Correlation ID: {correlation_id}",
        f"# Project: {project_id} | Operator: {operator_id}",
        "# ============================================================================",
    ]

    sorted_patches = sorted(
        staged_patches,
        key=lambda p: (
            str(p.get("target_file", "")),
            str(p.get("patch_id", "")),
        ),
    )

    for patch in sorted_patches:
        verified = bool(patch.get("verified", False))
        if not verified and not include_unverified:
            skipped_unverified += 1
            continue

        patch_id = str(patch.get("patch_id", "unknown-patch"))
        finding_id = str(patch.get("finding_id", "unknown-finding"))
        target_file = str(patch.get("target_file", ""))
        after_sha = str(patch.get("after_sha256", ""))
        confidence = patch.get("confidence", 0.0)
        unified_diff = str(patch.get("unified_diff", "")).strip("\r\n")
        if not unified_diff:
            continue

        matched_finding = findings_by_id.get(finding_id, {})
        cwe_id = str(matched_finding.get("cwe_id", patch.get("cwe_id", "CWE-UNKNOWN")))
        rationale = str(patch.get("rationale", "")).strip()

        included.append(
            {
                "patch_id": patch_id,
                "finding_id": finding_id,
                "cwe_id": cwe_id,
                "target_file": target_file,
                "verified": verified,
                "after_sha256": after_sha,
                "confidence": confidence,
            }
        )

        blocks.extend(
            [
                "",
                f"# Patch ID: {patch_id} | Finding: {finding_id} ({cwe_id})",
                f"# Target: {target_file} | Verified: {verified} | Post-Patch SHA-256: {after_sha}",
                f"# Rationale: {rationale}",
                unified_diff,
            ]
        )

    if not included:
        blocks.append("\n# No verified patches available for this campaign.")

    bundle_text = "\n".join(blocks) + "\n"
    bundle_sha256 = hashlib.sha256(bundle_text.encode("utf-8")).hexdigest()

    return PatchBundleManifest(
        correlation_id=correlation_id,
        project_id=project_id,
        operator_id=operator_id,
        verified_patch_count=len(included),
        skipped_unverified_count=skipped_unverified,
        bundle_sha256=bundle_sha256,
        included_patches=included,
        unified_patch_bundle=bundle_text,
    )
