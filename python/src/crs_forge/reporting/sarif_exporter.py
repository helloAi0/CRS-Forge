"""OASIS SARIF v2.1.0 exporter for CRS-Forge defensive security campaigns."""

from __future__ import annotations

import hashlib
from typing import Any, Mapping, Sequence

from crs_forge import __version__

SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)


def _severity_to_sarif_level(severity: str) -> str:
    upper = severity.strip().upper()
    if upper in ("CRITICAL", "HIGH"):
        return "error"
    if upper == "MEDIUM":
        return "warning"
    return "note"


def _compute_finding_fingerprint(cwe_id: str, file_path: str, line_start: int, summary: str) -> str:
    material = f"{cwe_id}|{file_path}|{line_start}|{summary}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def export_campaign_to_sarif(
    *,
    correlation_id: str,
    project_id: str,
    trust_zone: str,
    status: str,
    safety_audit_passed: bool,
    audit_chain_valid: bool,
    findings: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Builds a compliant SARIF v2.1.0 log dictionary from campaign findings."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for item in findings:
        cwe_id = str(item.get("cwe_id", "CWE-UNKNOWN"))
        severity = str(item.get("severity", "MEDIUM"))
        sarif_level = _severity_to_sarif_level(severity)
        file_path = str(item.get("file_path", "unknown"))
        line_start = max(1, int(item.get("line_start", 1)))
        line_end = max(line_start, int(item.get("line_end", line_start)))
        summary = str(item.get("summary", "Security finding detected by CRS-Forge."))
        finding_id = str(item.get("finding_id", ""))
        confidence = float(item.get("confidence", 0.0))

        if cwe_id not in rules_by_id:
            rules_by_id[cwe_id] = {
                "id": cwe_id,
                "name": cwe_id.replace("-", "_"),
                "shortDescription": {"text": f"CRS-Forge Defensive Check ({cwe_id})"},
                "defaultConfiguration": {"level": sarif_level},
            }

        fingerprint = _compute_finding_fingerprint(cwe_id, file_path, line_start, summary)
        results.append(
            {
                "ruleId": cwe_id,
                "level": sarif_level,
                "message": {"text": summary},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": file_path},
                            "region": {
                                "startLine": line_start,
                                "endLine": line_end,
                            },
                        }
                    }
                ],
                "fingerprints": {
                    "primaryLocationLineHash": fingerprint,
                },
                "properties": {
                    "findingId": finding_id,
                    "severity": severity,
                    "confidence": confidence,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CRS-Forge",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": status == "COMPLETED",
                        "properties": {
                            "correlationId": correlation_id,
                            "projectId": project_id,
                            "trustZone": trust_zone,
                            "campaignStatus": status,
                            "safetyAuditPassed": safety_audit_passed,
                            "auditChainValid": audit_chain_valid,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
