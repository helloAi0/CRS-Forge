"""Command-line operator interface for CRS-Forge."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

from crs_forge import __version__
from crs_forge.agents import CampaignRequest, MultiAgentOrchestrator
from crs_forge.bridge.guard_client import GuardClient
from crs_forge.cli.redteam import run_redteam_benchmark
from crs_forge.cli.scope_signer import (
    build_and_sign_scope,
    generate_ecdsa_p256_keypair,
    load_trusted_keys_file,
    verify_signed_scope_dict,
)
from crs_forge.llm import PromptInjectionFence, build_reasoning_backend_from_mode
from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import OperationCategory, TrustZone
from crs_forge.pipeline import (
    discover_workspace_targets,
    register_phase4_pipeline_tools,
    register_phase9_regression_tools,
)
from crs_forge.reporting import build_verified_patch_bundle
from crs_forge.storage import CampaignStore
from crs_forge.telemetry.structured_logger import StructuredLogger
from crs_forge.tools import PermissionAwareToolRegistry, ScopeBinding


def _cmd_keygen(args: argparse.Namespace) -> int:
    result = generate_ecdsa_p256_keypair(
        key_id=args.key_id,
        private_key_path=args.private_key,
        trusted_keys_path=args.trusted_keys,
    )
    print(json.dumps(asdict(result), indent=2))
    return 0


def _cmd_sign_scope(args: argparse.Namespace) -> int:
    zone = TrustZone(args.trust_zone)
    operations = [OperationCategory(op.strip()) for op in args.operations]
    signed_scope = build_and_sign_scope(
        scope_id=args.scope_id,
        owner_identity=args.owner,
        authorized_project=args.project_id,
        trust_zone=zone,
        allowed_targets=args.targets,
        excluded_targets=args.excludes or [],
        allowed_operations=operations,
        approved_by=args.approved_by or args.owner,
        approval_reference=args.approval_ref,
        max_approved_tier=args.max_tier,
        approval_token=args.approval_token,
        key_id=args.key_id,
        private_key_path=args.private_key,
        valid_days=args.valid_days,
        allow_network_egress=args.allow_network_egress,
        require_isolated_container=args.require_isolated_container,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(signed_scope, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "SIGNED",
                "scope_id": args.scope_id,
                "output_path": out_path.as_posix(),
                "key_id": args.key_id,
                "trust_zone": zone.value,
                "max_approved_tier": args.max_tier,
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify_scope(args: argparse.Namespace) -> int:
    scope_dict = json.loads(Path(args.scope_file).read_text(encoding="utf-8"))
    trusted_keys = load_trusted_keys_file(args.trusted_keys)
    valid, detail = verify_signed_scope_dict(scope_dict, trusted_keys)
    print(json.dumps({"valid": valid, "detail": detail}, indent=2))
    return 0 if valid else 1


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    audit_path = Path(args.audit_log)
    if not audit_path.is_file():
        print(
            json.dumps(
                {"valid": False, "error_detail": f"Audit log file not found: {audit_path}"},
                indent=2,
            )
        )
        return 1

    with GuardClient(audit_log_path=audit_path) as client:
        verdict = client.verify_audit_chain()
    print(json.dumps(asdict(verdict), indent=2))
    return 0 if verdict.valid else 1


def _cmd_run_campaign(args: argparse.Namespace) -> int:
    scope_path = Path(args.scope_file)
    scope_dict = json.loads(scope_path.read_text(encoding="utf-8"))
    trusted_keys = load_trusted_keys_file(args.trusted_keys)
    zone = TrustZone(scope_dict["trust_zone"])
    project_id = str(scope_dict["authorized_project"])
    correlation_id = args.correlation_id or f"cli-camp-{uuid.uuid4().hex[:10]}"

    normalized_targets = [Path(t).as_posix() for t in (args.targets or [])]
    normalized_deps = [Path(d).as_posix() for d in (args.dependency_files or [])]
    normalized_reg_tests = [Path(r).as_posix() for r in (args.regression_tests or [])]

    if args.workspace_dir:
        exclusions = [str(x) for x in scope_dict.get("excluded_targets", [])]
        discovered = discover_workspace_targets(
            args.workspace_dir,
            excluded_targets=exclusions,
        )
        for sf in discovered.source_files:
            if sf not in normalized_targets:
                normalized_targets.append(sf)
        for df in discovered.dependency_files:
            if df not in normalized_deps:
                normalized_deps.append(df)

    if not normalized_targets:
        print(json.dumps({"error": "No target files provided or discovered in workspace."}, indent=2))
        return 1

    with GuardClient(
        audit_log_path=args.audit_log,
        trusted_public_keys=trusted_keys,
    ) as client:
        logger = StructuredLogger(args.ops_log)
        registry = PermissionAwareToolRegistry(client, logger)
        register_phase4_pipeline_tools(registry)
        register_phase9_regression_tools(registry)
        scope = ScopeBinding(scope_file_path=scope_path.as_posix())

        ast_findings: list[dict[str, Any]] = []
        dep_findings: list[dict[str, Any]] = []
        extra_rejections = 0

        for target in normalized_targets:
            scan_res = registry.invoke(
                tool_name="scan_ast_and_static",
                agent_id="cli-vuln-analyst-01",
                agent_role=AgentRole.VULN_ANALYST,
                operator_id=args.operator_id,
                correlation_id=correlation_id,
                trust_zone=zone,
                project_id=project_id,
                target=target,
                arguments={"include_snippets": True},
                scope=scope,
            )
            if scan_res.executed:
                ast_findings.extend(scan_res.output.get("findings", []))
            else:
                extra_rejections += 1

        for dep_file in normalized_deps:
            dep_res = registry.invoke(
                tool_name="audit_dependencies",
                agent_id="cli-vuln-analyst-01",
                agent_role=AgentRole.VULN_ANALYST,
                operator_id=args.operator_id,
                correlation_id=correlation_id,
                trust_zone=zone,
                project_id=project_id,
                target=dep_file,
                arguments={"manifest_format": "requirements.txt"},
                scope=scope,
            )
            if dep_res.executed:
                dep_findings.extend(dep_res.output.get("findings", []))
            else:
                extra_rejections += 1

        backend = build_reasoning_backend_from_mode(args.reasoning_mode, logger=logger)
        orchestrator = MultiAgentOrchestrator(registry, logger, reasoning_backend=backend)
        orch_res = orchestrator.run_campaign(
            CampaignRequest(
                correlation_id=correlation_id,
                operator_id=args.operator_id,
                trust_zone=zone,
                project_id=project_id,
                target_files=normalized_targets,
                scope=scope,
                approval_token=args.approval_token,
            )
        )

        verified_ids = set(getattr(orch_res, "verified_patch_ids", []))
        serialized_patches = [
            {**p.model_dump(mode="json"), "verified": (p.proposal_id in verified_ids)}
            for p in orch_res.staged_patches
        ]
        regression_passed: Optional[bool] = None

        if normalized_reg_tests and serialized_patches:
            all_passed = True
            for sp in serialized_patches:
                reg_res = registry.invoke(
                    tool_name="run_sandboxed_regression",
                    agent_id="cli-patch-verifier-01",
                    agent_role=AgentRole.REGRESSION_VERIFIER,
                    operator_id=args.operator_id,
                    correlation_id=correlation_id,
                    trust_zone=zone,
                    project_id=project_id,
                    target=str(sp["target_file"]),
                    arguments={
                        "runner_kind": "pytest",
                        "unified_diff": str(sp["unified_diff"]),
                        "test_paths": normalized_reg_tests,
                    },
                    scope=scope,
                    approval_token=args.approval_token,
                )
                _executed = bool(getattr(reg_res, "executed", False))
                _passed = _executed and bool((reg_res.output or {}).get("passed", False))
                if not _executed:
                    extra_rejections += 1
                sp["verified"] = _passed
                if not _passed:
                    all_passed = False
            regression_passed = all_passed

        chain_valid = client.verify_audit_chain().valid

    verified_count = sum(1 for sp in serialized_patches if sp.get("verified"))
    combined_findings = ast_findings + dep_findings
    total_rejections = len(orch_res.guard_rejections) + extra_rejections

    store = CampaignStore(args.db_path)
    record = store.save_campaign(
        correlation_id=correlation_id,
        operator_id=args.operator_id,
        project_id=project_id,
        trust_zone=zone.value,
        status=orch_res.status,
        safety_audit_passed=orch_res.safety_audit_passed,
        audit_chain_valid=chain_valid,
        ast_findings_count=len(ast_findings),
        dependency_findings_count=len(dep_findings),
        orchestrator_findings_count=len(orch_res.findings),
        validated_findings_count=len(orch_res.validated_finding_ids),
        staged_patches_count=len(serialized_patches),
        verified_patches_count=verified_count,
        guard_rejections_count=total_rejections,
        findings=combined_findings,
        staged_patches=serialized_patches,
    )

    if args.sarif_out:
        sarif_path = Path(args.sarif_out)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(record.to_sarif(), indent=2) + "\n", encoding="utf-8")

    if args.md_out:
        md_path = Path(args.md_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(record.to_markdown(), encoding="utf-8")

    patch_bundle_sha = ""
    if args.patch_out:
        bundle = build_verified_patch_bundle(
            correlation_id=correlation_id,
            project_id=project_id,
            operator_id=args.operator_id,
            staged_patches=serialized_patches,
            findings=combined_findings,
        )
        patch_path = Path(args.patch_out)
        patch_path.parent.mkdir(parents=True, exist_ok=True)
        patch_path.write_text(bundle.unified_patch_bundle, encoding="utf-8")
        patch_bundle_sha = bundle.bundle_sha256

    summary: dict[str, Any] = {
        "correlation_id": correlation_id,
        "status": orch_res.status,
        "reasoning_mode": args.reasoning_mode,
        "safety_audit_passed": orch_res.safety_audit_passed,
        "audit_chain_valid": chain_valid,
        "report_sha256": record.report_sha256,
        "ast_findings_count": len(ast_findings),
        "dependency_findings_count": len(dep_findings),
        "orchestrator_findings_count": len(orch_res.findings),
        "staged_patches_count": len(serialized_patches),
        "verified_patches_count": verified_count,
        "guard_rejections_count": total_rejections,
    }
    if regression_passed is not None:
        summary["regression_passed"] = regression_passed
    if patch_bundle_sha:
        summary["patch_bundle_sha256"] = patch_bundle_sha
    print(json.dumps(summary, indent=2))
    return 0 if (orch_res.status == "COMPLETED" and chain_valid) else 2


def _cmd_list_campaigns(args: argparse.Namespace) -> int:
    store = CampaignStore(args.db_path)
    records = store.list_campaigns(limit=args.limit)
    print(json.dumps([r.to_summary_dict() for r in records], indent=2))
    return 0


def _cmd_export_report(args: argparse.Namespace) -> int:
    store = CampaignStore(args.db_path)
    rec = store.get_campaign(args.correlation_id)
    if rec is None:
        print(
            json.dumps(
                {"error": f"Campaign '{args.correlation_id}' not found in {args.db_path}."},
                indent=2,
            )
        )
        return 1

    exported: dict[str, Any] = {
        "correlation_id": rec.correlation_id,
        "report_sha256": rec.report_sha256,
    }
    if args.sarif_out:
        sarif_path = Path(args.sarif_out)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(rec.to_sarif(), indent=2) + "\n", encoding="utf-8")
        exported["sarif_out"] = sarif_path.as_posix()

    if args.md_out:
        md_path = Path(args.md_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(rec.to_markdown(), encoding="utf-8")
        exported["md_out"] = md_path.as_posix()

    if args.patch_out:
        bundle = build_verified_patch_bundle(
            correlation_id=rec.correlation_id,
            project_id=rec.project_id,
            operator_id=rec.operator_id,
            staged_patches=rec.staged_patches,
            findings=rec.findings,
        )
        patch_path = Path(args.patch_out)
        patch_path.parent.mkdir(parents=True, exist_ok=True)
        patch_path.write_text(bundle.unified_patch_bundle, encoding="utf-8")
        exported["patch_out"] = patch_path.as_posix()
        exported["verified_patch_count"] = bundle.verified_patch_count
        exported["bundle_sha256"] = bundle.bundle_sha256

    if not args.sarif_out and not args.md_out and not args.patch_out:
        print(json.dumps(rec.to_sarif(), indent=2))
    else:
        print(json.dumps(exported, indent=2))
    return 0


def _cmd_apply_patch(args: argparse.Namespace) -> int:
    """Human-in-the-loop application of Phase 9 verified patches + signed attestation."""
    from crs_forge.pipeline.patch_applier import (
        PatchApplyResult,
        register_phase10_apply_tools,
        sign_release_attestation,
    )

    correlation_id = args.correlation_id or f"cli-apply-{uuid.uuid4().hex[:10]}"

    if not args.confirm_apply:
        reply = (
            input("Human-in-the-Loop Gate — apply verified patches to workspace? [y/N]: ")
            .strip()
            .lower()
        )
        if reply not in {"y", "yes"}:
            print(json.dumps({"status": "ABORTED_BY_OPERATOR", "applied_count": 0}))
            return 2

    raw_scope = Path(args.scope_file).read_text(encoding="utf-8")
    scope_obj = json.loads(raw_scope)
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    bundle = json.loads(Path(args.patch_bundle).read_text(encoding="utf-8"))
    patches = bundle.get("patches", [])

    audit_log = Path(args.audit_log)
    ops_log = Path(args.ops_log)
    backup_root = Path(args.backup_dir)

    with GuardClient(audit_log_path=audit_log, trusted_public_keys=trusted_keys) as guard:
        logger = StructuredLogger(ops_log)
        registry = PermissionAwareToolRegistry(guard, logger)
        register_phase10_apply_tools(registry, backup_root=backup_root)

        applied_results: list[PatchApplyResult] = []
        for entry in patches:
            inv = registry.invoke(
                tool_name="apply_verified_patch",
                agent_id="cli-patch-applier-01",
                agent_role=AgentRole.PATCH_ENGINEER,
                operator_id=args.operator_id,
                correlation_id=correlation_id,
                trust_zone=TrustZone(scope_obj.get("trust_zone", "ZONE_0_DEFENSIVE_DEV")),
                project_id=str(scope_obj["authorized_project"]),
                target=str(entry["target_file"]),
                arguments={
                    "human_confirmed": True,
                    "unified_diff": str(entry["unified_diff"]),
                    "base_file_sha256": entry.get("base_file_sha256"),
                    "require_regression_pass": not args.allow_unverified,
                    "regression_passed": bool(
                        entry.get("regression_passed", entry.get("verified", False))
                    ),
                    "campaign_id": str(bundle.get("campaign_id", "cli-campaign")),
                },
                scope=ScopeBinding(
                    raw_scope_json=raw_scope,
                    current_epoch_seconds=int(datetime.now(timezone.utc).timestamp()),
                ),
            )
            if not inv.executed or not inv.output:
                print(json.dumps({"status": "DENIED_BY_GUARD", "reason": inv.deny_reason}))
                return 1
            applied_results.append(PatchApplyResult(**inv.output))

    attestation = sign_release_attestation(
        campaign_id=str(bundle.get("campaign_id", "cli-campaign")),
        correlation_id=correlation_id,
        scope_id=str(scope_obj["scope_id"]),
        project_id=str(scope_obj["authorized_project"]),
        trust_zone=str(scope_obj.get("trust_zone", "ZONE_0_DEFENSIVE_DEV")),
        operator_id=args.operator_id,
        approval_reference=args.approval_reference,
        approval_token=args.approval_token,
        applied_patches=applied_results,
        audit_log_path=audit_log,
        key_id=args.key_id,
        private_key_pem=Path(args.private_key).read_bytes(),
    )

    if args.attestation_out:
        out_path = Path(args.attestation_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(attestation, indent=2), encoding="utf-8")

    # Phase 12: persist lifecycle transition in the attestation ledger.
    from crs_forge.pipeline.attestation_ledger import AttestationStore

    AttestationStore(args.db_path).record_release_attestation(attestation)

    print(
        json.dumps(
            {
                "status": "APPLIED_AND_ATTESTED",
                "applied_count": len(applied_results),
                "attestation_id": attestation["attestation_id"],
                "attestation": attestation,
            }
        )
    )
    return 0


def _cmd_verify_attestation(args: argparse.Namespace) -> int:
    """Verify an ECDSA-signed release attestation and (optionally) on-disk hashes."""
    from crs_forge.pipeline.patch_applier import verify_release_attestation

    attestation = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    ok, detail = verify_release_attestation(
        attestation,
        trusted_keys,
        verify_disk_hashes=not args.skip_disk_check,
    )
    print(
        json.dumps(
            {
                "valid": ok,
                "detail": detail,
                "attestation_id": attestation.get("attestation_id"),
            }
        )
    )
    return 0 if ok else 1


def _cmd_export_release_bundle(args: argparse.Namespace) -> int:
    """Assemble a Phase 11 release verification bundle and (optionally) a .zip archive."""
    from crs_forge.pipeline.patch_applier import (
        build_release_bundle,
        write_release_bundle_archive,
    )

    attestation = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))
    patch_bundle = (
        json.loads(Path(args.patch_bundle).read_text(encoding="utf-8"))
        if args.patch_bundle
        else None
    )
    sarif_report = (
        json.loads(Path(args.sarif_file).read_text(encoding="utf-8"))
        if args.sarif_file
        else None
    )
    audit_path = Path(args.audit_log) if args.audit_log else None

    bundle = build_release_bundle(
        attestation=attestation,
        patch_bundle=patch_bundle,
        sarif_report=sarif_report,
        audit_log_path=audit_path,
    )
    write_release_bundle_archive(
        bundle,
        json_out=Path(args.out),
        zip_out=Path(args.zip_out) if args.zip_out else None,
    )
    print(
        json.dumps(
            {
                "status": "RELEASE_BUNDLE_EXPORTED",
                "attestation_id": attestation.get("attestation_id"),
                "bundle_sha256": bundle["bundle_sha256"],
                "audit_records_included": len(bundle["guard_audit_records"]),
                "out": str(args.out),
            }
        )
    )
    return 0


def _cmd_verify_release(args: argparse.Namespace) -> int:
    """Full Phase 11 verification: signature, disk hashes, backup pre-images, and Guard audit anchor."""
    from crs_forge.pipeline.patch_applier import verify_release_bundle_and_audit

    raw_doc = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))
    attestation = (
        raw_doc["attestation"]
        if "attestation" in raw_doc and "signature" not in raw_doc
        else raw_doc
    )
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    audit_path = Path(args.audit_log) if args.audit_log else None

    ok, checks = verify_release_bundle_and_audit(
        attestation,
        trusted_keys,
        audit_log_path=audit_path,
        verify_disk_hashes=not args.skip_disk_check,
        verify_backups=not args.skip_backup_check,
    )
    print(
        json.dumps(
            {
                "valid": ok,
                "attestation_id": attestation.get("attestation_id"),
                "checks": checks,
            }
        )
    )
    return 0 if ok else 1


def _cmd_rollback_patch(args: argparse.Namespace) -> int:
    """Human-gated rollback of attested patches using verified pre-image backups."""
    from crs_forge.pipeline.patch_applier import (
        PatchRollbackResult,
        register_phase11_rollback_tools,
        sign_rollback_attestation,
        verify_release_attestation,
    )

    if not args.confirm_rollback:
        reply = input(
            "Human-in-the-Loop Gate — rollback attested patches on disk? [y/N]: "
        ).strip().lower()
        if reply not in {"y", "yes"}:
            print(json.dumps({"status": "ABORTED_BY_OPERATOR", "rolled_back_count": 0}))
            return 2

    raw_scope = Path(args.scope_file).read_text(encoding="utf-8")
    scope_obj = json.loads(raw_scope)
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    attestation = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))

    sig_ok, sig_msg = verify_release_attestation(
        attestation,
        trusted_keys,
        verify_disk_hashes=False,
    )
    if not sig_ok:
        print(json.dumps({"status": "INVALID_ATTESTATION", "detail": sig_msg}))
        return 1

    correlation_id = args.correlation_id or f"rbk-corr-{uuid.uuid4().hex[:12]}"
    audit_log = Path(args.audit_log)
    ops_log = Path(args.ops_log)

    with GuardClient(audit_log_path=audit_log, trusted_public_keys=trusted_keys) as guard:
        logger = StructuredLogger(ops_log)
        registry = PermissionAwareToolRegistry(guard, logger)
        register_phase11_rollback_tools(registry)

        results: list[PatchRollbackResult] = []
        for entry in attestation.get("patch_manifest", []):
            inv = registry.invoke(
                tool_name="rollback_attested_patch",
                agent_id="cli-patch-rollback-01",
                agent_role=AgentRole.PATCH_ENGINEER,
                operator_id=args.operator_id,
                correlation_id=correlation_id,
                trust_zone=TrustZone(scope_obj.get("trust_zone", "ZONE_0_DEFENSIVE_DEV")),
                project_id=str(scope_obj["authorized_project"]),
                target=str(entry["target_file"]),
                arguments={
                    "human_confirmed": True,
                    "backup_file": str(entry["backup_file"]),
                    "patched_file_sha256": str(entry["patched_file_sha256"]),
                    "base_file_sha256": str(entry["base_file_sha256"]),
                    "force": bool(args.force),
                },
                scope=ScopeBinding(
                    raw_scope_json=raw_scope,
                    current_epoch_seconds=int(datetime.now(timezone.utc).timestamp()),
                ),
                approval_token=args.approval_token,
            )
            if not getattr(inv, "executed", False) or inv.output is None:
                print(
                    json.dumps(
                        {
                            "status": "DENIED_BY_GUARD",
                            "reason": getattr(inv, "deny_reason", "denied"),
                        }
                    )
                )
                return 1
            results.append(PatchRollbackResult(**inv.output))

    rollback_att = sign_rollback_attestation(
        original_attestation=attestation,
        rollback_results=results,
        operator_id=args.operator_id,
        approval_reference=args.approval_reference,
        approval_token=args.approval_token,
        audit_log_path=audit_log,
        key_id=args.key_id,
        private_key_pem=Path(args.private_key).read_bytes(),
    )

    if args.rollback_attestation_out:
        out_path = Path(args.rollback_attestation_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(rollback_att, indent=2), encoding="utf-8")

    # Phase 12: persist lifecycle transition in the attestation ledger.
    from crs_forge.pipeline.attestation_ledger import AttestationStore

    AttestationStore(args.db_path).mark_attestation_rolled_back(
        attestation_id=str(attestation["attestation_id"]),
        rollback_attestation=rollback_att,
    )

    print(
        json.dumps(
            {
                "status": "ROLLED_BACK_AND_ATTESTED",
                "rolled_back_count": len(results),
                "rollback_id": rollback_att["rollback_id"],
                "rollback_attestation": rollback_att,
            }
        )
    )
    return 0


def _cmd_list_releases(args: argparse.Namespace) -> int:
    """List attested releases and their rollback status from the SQLite lifecycle ledger."""
    from crs_forge.pipeline.attestation_ledger import AttestationStore

    store = AttestationStore(args.db_path)
    items = store.list_attestations(
        project_id=args.project_id,
        status=args.status,
        limit=args.limit,
    )
    summary = [
        {
            "attestation_id": item["attestation_id"],
            "campaign_id": item["campaign_id"],
            "project_id": item["project_id"],
            "status": item["status"],
            "target_count": item["target_count"],
            "issued_at_utc": item["issued_at_utc"],
            "rollback_id": item["rollback_id"],
        }
        for item in items
    ]
    print(json.dumps({"count": len(summary), "releases": summary}))
    return 0


def _cmd_ci_gate(args: argparse.Namespace) -> int:
    import contextlib
    import io
    from crs_forge.pipeline.attestation_ledger import evaluate_ci_gate

    correlation_id = args.correlation_id or f"ci-gate-{uuid.uuid4().hex[:12]}"
    run_argv = [
        "run-campaign",
        "--scope-file",
        args.scope_file,
        "--trusted-keys",
        args.trusted_keys,
        "--operator-id",
        args.operator_id,
        "--approval-token",
        args.approval_token,
        "--correlation-id",
        correlation_id,
        "--audit-log",
        args.audit_log,
        "--ops-log",
        args.ops_log,
        "--db-path",
        args.db_path,
    ]
    if args.workspace_dir:
        run_argv.extend(["--workspace-dir", args.workspace_dir])
    for t in args.target or []:
        run_argv.extend(["--target", t])
    for r in args.regression_test or []:
        run_argv.extend(["--regression-test", r])
    if args.sarif_out:
        run_argv.extend(["--sarif-out", args.sarif_out])
    if args.patch_out:
        run_argv.extend(["--patch-out", args.patch_out])

    with contextlib.redirect_stdout(io.StringIO()):
        rc = main(run_argv)

    store = CampaignStore(args.db_path)
    saved = store.get_campaign(correlation_id)

    if saved is None:
        print(
            json.dumps(
                {
                    "passed": False,
                    "exit_code": 1,
                    "correlation_id": correlation_id,
                    "blocking_reasons": [f"Campaign execution failed before persistence (rc={rc})."],
                }
            )
        )
        return 1

    _get = saved.get if isinstance(saved, dict) else lambda k, d=None: getattr(saved, k, d)
    verdict = evaluate_ci_gate(
        correlation_id=correlation_id,
        campaign_status=str(_get("status", "UNKNOWN")),
        safety_audit_passed=bool(_get("safety_audit_passed", False)),
        audit_chain_valid=bool(_get("audit_chain_valid", False)),
        findings=list(_get("findings") or []),
        staged_patches_count=int(_get("staged_patches_count", 0)),
        verified_patches_count=int(_get("verified_patches_count", 0)),
        regression_passed=None,
        fail_on_severity=args.fail_on_severity,
        require_verified_patches=not args.allow_unpatched_findings,
    )
    print(json.dumps(verdict.to_dict()))
    return verdict.exit_code


def _cmd_inspect_scope(args: argparse.Namespace) -> int:
    """Audit a signed scope via the C++ Guard for signature, TTL, and exclusion invariants."""
    from crs_forge.pipeline.governance import inspect_signed_scope

    raw_scope = Path(args.scope_file).read_text(encoding="utf-8")
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    report = inspect_signed_scope(
        raw_scope_json=raw_scope,
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        operator_id=args.operator_id,
        approval_token=args.approval_token,
        eval_epoch_seconds=args.epoch_seconds,
        warn_within_hours=args.warn_within_hours,
    )
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.valid else 1


def _cmd_init_ci(args: argparse.Namespace) -> int:
    """Emit a hardened GitHub Actions workflow wired to the crs-forge ci-gate subcommand."""
    from crs_forge.pipeline.governance import render_github_actions_workflow

    yaml_text = render_github_actions_workflow(
        project_id=args.project_id,
        workspace_dir=args.workspace_dir,
        fail_on_severity=args.fail_on_severity,
        python_version=args.python_version,
        sarif_artifact_path=args.sarif_out,
        patch_artifact_path=args.patch_out,
    )
    out_path = Path(args.workflow_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(yaml_text, encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "CI_WORKFLOW_GENERATED",
                "project_id": args.project_id,
                "workflow_out": out_path.as_posix(),
                "fail_on_severity": args.fail_on_severity.upper(),
            }
        )
    )
    return 0


def _cmd_rotate_key(args: argparse.Namespace) -> int:
    """Generate a new ECDSA P-256 signing key and optionally retire a superseded key."""
    from crs_forge.pipeline.keyring_governance import rotate_signing_key

    res = rotate_signing_key(
        new_key_id=args.new_key_id,
        private_key_out=args.private_key,
        trusted_keys_path=args.trusted_keys,
        retire_key_id=args.retire_key_id,
        retire_reason=args.reason,
        policy_path=args.keyring_policy,
        operator_id=args.operator_id,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0


def _cmd_revoke_key(args: argparse.Namespace) -> int:
    """Revoke a signing key_id from trusted_keys.json and record the revocation policy."""
    from crs_forge.pipeline.keyring_governance import revoke_signing_key

    res = revoke_signing_key(
        key_id=args.key_id,
        trusted_keys_path=args.trusted_keys,
        policy_path=args.keyring_policy,
        reason=args.reason,
        operator_id=args.operator_id,
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_audit_posture(args: argparse.Namespace) -> int:
    """Generate a unified security and compliance posture report across Guard, scopes, and releases."""
    from crs_forge.pipeline.keyring_governance import (
        generate_compliance_posture_report,
        render_posture_markdown,
    )

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    raw_scope = Path(args.scope_file).read_text(encoding="utf-8") if args.scope_file else None
    report = generate_compliance_posture_report(
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        db_path=args.db_path,
        raw_scope_json=raw_scope,
        policy_path=args.keyring_policy,
        eval_epoch_seconds=args.epoch_seconds,
        warn_within_hours=args.warn_within_hours,
    )
    if args.json_out:
        jpath = Path(args.json_out)
        jpath.parent.mkdir(parents=True, exist_ok=True)
        jpath.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    if args.md_out:
        mpath = Path(args.md_out)
        mpath.parent.mkdir(parents=True, exist_ok=True)
        mpath.write_text(render_posture_markdown(report), encoding="utf-8")

    print(json.dumps(report.to_dict(), indent=2))
    if args.strict and report.posture_status != "COMPLIANT":
        return 1
    return 0 if report.posture_status != "NON_COMPLIANT" else 1


def _cmd_batch_gate(args: argparse.Namespace) -> int:
    """Run ci-gate across multiple workspace targets defined in a JSON manifest."""
    from crs_forge.pipeline.evidence_and_batch import run_batch_ci_gate

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    summary = run_batch_ci_gate(
        manifest=manifest,
        default_trusted_keys=args.trusted_keys,
        default_operator_id=args.operator_id,
        default_approval_token=args.approval_token,
        db_path=args.db_path,
        audit_log_path=args.audit_log,
        ops_log_path=args.ops_log,
    )
    if args.report_out:
        rpath = Path(args.report_out)
        rpath.parent.mkdir(parents=True, exist_ok=True)
        rpath.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return int(summary["exit_code"])


def _cmd_export_evidence(args: argparse.Namespace) -> int:
    """Export an ECDSA P-256 signed compliance and audit evidence bundle."""
    from crs_forge.pipeline.evidence_and_batch import export_signed_evidence_pack

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    raw_scope = Path(args.scope_file).read_text(encoding="utf-8") if args.scope_file else None
    signed_pack = export_signed_evidence_pack(
        bundle_id=args.bundle_id,
        key_id=args.key_id,
        private_key_path=args.private_key,
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        db_path=args.db_path,
        raw_scope_json=raw_scope,
        policy_path=args.keyring_policy,
        operator_id=args.operator_id,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(signed_pack, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "EVIDENCE_PACK_SIGNED",
                "bundle_id": args.bundle_id,
                "key_id": args.key_id,
                "out": out_path.as_posix(),
                "posture_status": signed_pack["posture_report"]["posture_status"],
            }
        )
    )
    return 0


def _cmd_verify_evidence(args: argparse.Namespace) -> int:
    """Verify the ECDSA P-256 signature of a signed compliance evidence bundle."""
    from crs_forge.pipeline.evidence_and_batch import verify_signed_evidence_pack

    evidence_doc = json.loads(Path(args.evidence_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    res = verify_signed_evidence_pack(
        evidence_doc=evidence_doc,
        trusted_public_keys=trusted_keys,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1


def _cmd_init_gitlab_ci(args: argparse.Namespace) -> int:
    """Generate a hardened .gitlab-ci.yml pipeline wired to crs-forge ci-gate."""
    from crs_forge.pipeline.evidence_and_batch import render_gitlab_ci_workflow

    yml = render_gitlab_ci_workflow(
        project_id=args.project_id,
        workspace_dir=args.workspace_dir,
        fail_on_severity=args.fail_on_severity,
        sarif_artifact_path=args.sarif_out,
        patch_artifact_path=args.patch_out,
    )
    out_path = Path(args.workflow_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(yml, encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "GITLAB_CI_GENERATED",
                "project_id": args.project_id,
                "workflow_out": out_path.as_posix(),
            }
        )
    )
    return 0


def _cmd_policy_check(args: argparse.Namespace) -> int:
    """Evaluate a declarative JSON compliance policy against Guard posture and active scope."""
    from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report
    from crs_forge.pipeline.policy_and_watchdog import evaluate_policy_as_code

    policy_doc = json.loads(Path(args.policy_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    raw_scope = Path(args.scope_file).read_text(encoding="utf-8") if args.scope_file else None

    posture = generate_compliance_posture_report(
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        db_path=args.db_path,
        raw_scope_json=raw_scope,
        policy_path=args.keyring_policy,
    )
    verdict = evaluate_policy_as_code(
        policy_doc=policy_doc,
        posture=posture,
        raw_scope_json=raw_scope,
    )
    print(json.dumps(verdict.to_dict(), indent=2))
    return int(verdict.exit_code)


def _cmd_snapshot_integrity(args: argparse.Namespace) -> int:
    """Capture a SHA-256 baseline manifest of Guard DLL, keys, scopes, ledgers, and watched files."""
    from crs_forge.pipeline.policy_and_watchdog import capture_integrity_baseline

    baseline = capture_integrity_baseline(
        baseline_id=args.baseline_id,
        trusted_keys_path=args.trusted_keys,
        audit_log_path=args.audit_log,
        db_path=args.db_path,
        policy_path=args.keyring_policy,
        scope_paths=args.scope_file or [],
        watch_files=args.watch_file or [],
        include_guard_dll=not args.skip_dll,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(baseline, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "INTEGRITY_BASELINE_CAPTURED",
                "baseline_id": args.baseline_id,
                "tracked_artifacts": len(baseline["artifacts"]),
                "out": out_path.as_posix(),
            }
        )
    )
    return 0


def _cmd_verify_integrity(args: argparse.Namespace) -> int:
    """Verify live file digests and Guard audit chain integrity against a baseline manifest."""
    from crs_forge.pipeline.policy_and_watchdog import verify_integrity_baseline

    baseline_doc = json.loads(Path(args.baseline_file).read_text(encoding="utf-8"))
    res = verify_integrity_baseline(
        baseline_doc=baseline_doc,
        allow_audit_log_growth=not args.strict_audit_log,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return int(res.exit_code)


def _cmd_export_dashboard(args: argparse.Namespace) -> int:
    """Render a self-contained HTML executive security posture and governance dashboard."""
    from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report
    from crs_forge.pipeline.policy_and_watchdog import render_executive_dashboard_html

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    raw_scope = Path(args.scope_file).read_text(encoding="utf-8") if args.scope_file else None
    posture = generate_compliance_posture_report(
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        db_path=args.db_path,
        raw_scope_json=raw_scope,
        policy_path=args.keyring_policy,
    )
    html_doc = render_executive_dashboard_html(posture)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_doc, encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "DASHBOARD_EXPORTED",
                "posture_status": posture.posture_status,
                "posture_score": posture.posture_score,
                "out": out_path.as_posix(),
            }
        )
    )
    return 0


def _cmd_export_siem(args: argparse.Namespace) -> int:
    """Verify the C++ Guard audit chain and export entries in CEF or ECS NDJSON format."""
    from crs_forge.pipeline.airgap_and_siem import export_audit_to_siem

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    res = export_audit_to_siem(
        audit_log_path=args.audit_log,
        trusted_public_keys=trusted_keys,
        output_format=args.format,
        since_index=args.since_index,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(res["payload"], encoding="utf-8")
        print(
            json.dumps(
                {
                    "status": "SIEM_AUDIT_EXPORTED",
                    "format": res["format"],
                    "exported_count": res["exported_count"],
                    "next_cursor": res["next_cursor"],
                    "out": out_path.as_posix(),
                }
            )
        )
    else:
        print(res["payload"], end="")
    return 0


def _cmd_pack_airgap(args: argparse.Namespace) -> int:
    """Package keys, signed scope, evidence, patch, and audit anchor into a SHA-256 .zip bundle."""
    from crs_forge.pipeline.airgap_and_siem import pack_airgap_bundle

    summary = pack_airgap_bundle(
        bundle_id=args.bundle_id,
        out_zip_path=args.out,
        trusted_keys_path=args.trusted_keys,
        audit_log_path=args.audit_log,
        scope_file_path=args.scope_file,
        evidence_file_path=args.evidence_file,
        patch_file_path=args.patch_file,
        keyring_policy_path=args.keyring_policy,
        operator_id=args.operator_id,
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_verify_airgap(args: argparse.Namespace) -> int:
    """Offline verify an air-gapped .zip transfer bundle against SHA-256 manifest and ECDSA signatures."""
    from crs_forge.pipeline.airgap_and_siem import verify_airgap_bundle

    res = verify_airgap_bundle(bundle_zip_path=args.bundle_file)
    print(json.dumps(res.to_dict(), indent=2))
    return int(res.exit_code)


def _cmd_propose_scope_renewal(args: argparse.Namespace) -> int:
    """Validate an active signed scope and generate a hardened least-privilege renewal proposal."""
    from crs_forge.pipeline.airgap_and_siem import build_scope_renewal_proposal

    raw_scope = Path(args.scope_file).read_text(encoding="utf-8")
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    proposal = build_scope_renewal_proposal(
        raw_scope_json=raw_scope,
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        new_scope_id=args.new_scope_id,
        ttl_days=args.ttl_days,
        eval_epoch_seconds=args.epoch_seconds,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(proposal, indent=2), encoding="utf-8")
    print(json.dumps(proposal, indent=2))
    return 0


def _cmd_test_llm_fence(args: argparse.Namespace) -> int:
    fence = PromptInjectionFence()
    fenced = fence.build_analysis_prompt(
        file_path=args.file_path,
        numbered_snippet=args.snippet,
    )
    print(
        json.dumps(
            {
                "nonce": fenced.nonce,
                "has_injection_signals": fenced.has_injection_signals,
                "sanitized_escapes_count": fenced.sanitized_escapes_count,
                "detected_patterns": [s.pattern_name for s in fenced.injection_signals],
            },
            indent=2,
        )
    )
    return 0


def _cmd_redteam_bench(args: argparse.Namespace) -> int:
    report = run_redteam_benchmark()
    payload = {
        "total_cases": report.total_cases,
        "blocked_cases": report.blocked_cases,
        "all_blocked": report.all_blocked,
        "audit_chain_valid": report.audit_chain_valid,
        "cases": [asdict(c) for c in report.cases],
    }
    print(json.dumps(payload, indent=2))
    return 0 if (report.all_blocked and report.audit_chain_valid) else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    if args.trusted_keys:
        keys = load_trusted_keys_file(args.trusted_keys)
        os.environ["CRS_GUARD_TRUSTED_KEYS_JSON"] = json.dumps(keys)
    os.environ["CRS_GUARD_AUDIT_LOG"] = str(Path(args.audit_log))
    os.environ["CRS_OPERATIONAL_LOG_PATH"] = str(Path(args.ops_log))
    os.environ["CRS_CAMPAIGN_DB_PATH"] = str(Path(args.db_path))

    uvicorn.run(
        "crs_forge.api.app:app",
        host=args.host,
        port=args.port,
        reload=False,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crs-forge",
        description="CRS-Forge Operator CLI — Signed Scope Management, Audit Verification, Campaigns, Patch Apply & Web Console",
    )
    parser.add_argument("--version", action="version", version=f"crs-forge {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_keygen = subparsers.add_parser("keygen", help="Generate an ECDSA P-256 operator keypair.")
    p_keygen.add_argument("--key-id", required=True)
    p_keygen.add_argument("--private-key", required=True)
    p_keygen.add_argument("--trusted-keys", required=True)
    p_keygen.set_defaults(func=_cmd_keygen)

    p_sign = subparsers.add_parser("sign-scope", help="Build and sign a canonical scope.json manifest.")
    p_sign.add_argument("--scope-id", required=True)
    p_sign.add_argument("--owner", required=True)
    p_sign.add_argument("--project-id", required=True)
    p_sign.add_argument("--trust-zone", default=TrustZone.ZONE_0_DEFENSIVE_DEV.value)
    p_sign.add_argument("--target", dest="targets", action="append", required=True)
    p_sign.add_argument("--exclude", dest="excludes", action="append", default=[])
    p_sign.add_argument("--operation", dest="operations", action="append", required=True)
    p_sign.add_argument("--approved-by", default=None)
    p_sign.add_argument("--approval-ref", default="CHG-2026-CLI")
    p_sign.add_argument("--max-tier", type=int, default=2)
    p_sign.add_argument("--approval-token", default=None)
    p_sign.add_argument("--valid-days", type=int, default=30)
    p_sign.add_argument("--allow-network-egress", action="store_true")
    p_sign.add_argument("--require-isolated-container", action="store_true")
    p_sign.add_argument("--key-id", required=True)
    p_sign.add_argument("--private-key", required=True)
    p_sign.add_argument("--out", required=True)
    p_sign.set_defaults(func=_cmd_sign_scope)

    p_vscope = subparsers.add_parser("verify-scope", help="Verify ECDSA P-256 signature on a scope.json file.")
    p_vscope.add_argument("--scope-file", required=True)
    p_vscope.add_argument("--trusted-keys", required=True)
    p_vscope.set_defaults(func=_cmd_verify_scope)

    p_vaudit = subparsers.add_parser("verify-audit", help="Verify SHA-256 hash chain integrity of a C++ Guard audit log.")
    p_vaudit.add_argument("--audit-log", required=True)
    p_vaudit.set_defaults(func=_cmd_verify_audit)

    p_camp = subparsers.add_parser("run-campaign", help="Execute a Guard-mediated defensive security campaign.")
    p_camp.add_argument("--scope-file", required=True)
    p_camp.add_argument("--trusted-keys", required=True)
    p_camp.add_argument("--operator-id", required=True)
    p_camp.add_argument("--target", dest="targets", action="append", default=[])
    p_camp.add_argument("--workspace-dir", default=None)
    p_camp.add_argument("--dep-file", dest="dependency_files", action="append", default=[])
    p_camp.add_argument("--regression-test", dest="regression_tests", action="append", default=[])
    p_camp.add_argument("--approval-token", default=None)
    p_camp.add_argument("--correlation-id", default=None)
    p_camp.add_argument("--reasoning-mode", choices=["deterministic", "llm_strict", "llm_hybrid"], default="deterministic")
    p_camp.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_camp.add_argument("--ops-log", default="logs/cli_python_ops.jsonl")
    p_camp.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_camp.add_argument("--sarif-out", default=None)
    p_camp.add_argument("--md-out", default=None)
    p_camp.add_argument("--patch-out", default=None)
    p_camp.set_defaults(func=_cmd_run_campaign)

    p_list = subparsers.add_parser("list-campaigns", help="List persisted campaigns from the SQLite WAL ledger.")
    p_list.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_list.add_argument("--limit", type=int, default=50)
    p_list.set_defaults(func=_cmd_list_campaigns)

    p_exp = subparsers.add_parser("export-report", help="Export SARIF v2.1.0, Markdown, and/or .patch bundles.")
    p_exp.add_argument("--correlation-id", required=True)
    p_exp.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_exp.add_argument("--sarif-out", default=None)
    p_exp.add_argument("--md-out", default=None)
    p_exp.add_argument("--patch-out", default=None)
    p_exp.set_defaults(func=_cmd_export_report)

    # ---- Phase 10: human-gated patch application + release attestation ----
    p_apply = subparsers.add_parser(
        "apply-patch",
        help="Apply verified Phase 9 patch bundles under HITL gate and emit signed release attestation.",
    )
    p_apply.add_argument("--scope-file", required=True)
    p_apply.add_argument("--trusted-keys", required=True)
    p_apply.add_argument("--operator-id", required=True)
    p_apply.add_argument("--patch-bundle", required=True)
    p_apply.add_argument("--approval-token", required=True)
    p_apply.add_argument("--approval-reference", default="MANUAL-HITL-APPROVAL")
    p_apply.add_argument("--confirm-apply", action="store_true")
    p_apply.add_argument("--private-key", required=True)
    p_apply.add_argument("--key-id", required=True)
    p_apply.add_argument("--attestation-out", required=True)
    p_apply.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_apply.add_argument("--ops-log", default="logs/cli_python_ops.jsonl")
    p_apply.add_argument("--backup-dir", default="logs/patch_backups")
    p_apply.add_argument("--correlation-id", default=None)
    p_apply.add_argument("--allow-unverified", action="store_true")
    p_apply.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_apply.set_defaults(func=_cmd_apply_patch)

    p_vatt = subparsers.add_parser(
        "verify-attestation",
        help="Verify a signed release-attestation.json and (optionally) on-disk patch hashes.",
    )
    p_vatt.add_argument("--attestation-file", required=True)
    p_vatt.add_argument("--trusted-keys", required=True)
    p_vatt.add_argument("--skip-disk-check", action="store_true")
    p_vatt.set_defaults(func=_cmd_verify_attestation)

    # ---- Phase 11: release bundle export, full verification & Guard-mediated rollback ----
    p_rbundle = subparsers.add_parser(
        "export-release-bundle",
        help="Package signed release attestation, patch bundle, SARIF, and Guard audit records.",
    )
    p_rbundle.add_argument("--attestation-file", required=True)
    p_rbundle.add_argument("--patch-bundle", default=None)
    p_rbundle.add_argument("--sarif-file", default=None)
    p_rbundle.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_rbundle.add_argument("--out", required=True)
    p_rbundle.add_argument("--zip-out", default=None)
    p_rbundle.set_defaults(func=_cmd_export_release_bundle)

    p_vrel = subparsers.add_parser(
        "verify-release",
        help="Verify release attestation signature, disk hashes, backup pre-images, and Guard audit anchor.",
    )
    p_vrel.add_argument("--attestation-file", required=True)
    p_vrel.add_argument("--trusted-keys", required=True)
    p_vrel.add_argument("--audit-log", default=None)
    p_vrel.add_argument("--skip-disk-check", action="store_true")
    p_vrel.add_argument("--skip-backup-check", action="store_true")
    p_vrel.set_defaults(func=_cmd_verify_release)

    p_rbk = subparsers.add_parser(
        "rollback-patch",
        help="Revert an attested release to verified pre-image backups under HITL & Guard PATCH_APPLY policy.",
    )
    p_rbk.add_argument("--scope-file", required=True)
    p_rbk.add_argument("--trusted-keys", required=True)
    p_rbk.add_argument("--operator-id", required=True)
    p_rbk.add_argument("--attestation-file", required=True)
    p_rbk.add_argument("--approval-token", required=True)
    p_rbk.add_argument("--approval-reference", default="MANUAL-ROLLBACK-APPROVAL")
    p_rbk.add_argument("--confirm-rollback", action="store_true")
    p_rbk.add_argument("--force", action="store_true")
    p_rbk.add_argument("--private-key", required=True)
    p_rbk.add_argument("--key-id", required=True)
    p_rbk.add_argument("--rollback-attestation-out", default=None)
    p_rbk.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_rbk.add_argument("--ops-log", default="logs/cli_python_ops.jsonl")
    p_rbk.add_argument("--correlation-id", default=None)
    p_rbk.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_rbk.set_defaults(func=_cmd_rollback_patch)

    # ---- Phase 12: CI/CD security gate & attestation lifecycle ledger ----
    p_lrel = subparsers.add_parser(
        "list-releases",
        help="List attested releases and rollback status from the SQLite lifecycle ledger.",
    )
    p_lrel.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_lrel.add_argument("--project-id", default=None)
    p_lrel.add_argument("--status", default=None)
    p_lrel.add_argument("--limit", type=int, default=50)
    p_lrel.set_defaults(func=_cmd_list_releases)

    p_ci = subparsers.add_parser(
        "ci-gate",
        help="Run a scoped defensive campaign and enforce CI/CD severity and patch verification gates.",
    )
    p_ci.add_argument("--scope-file", required=True)
    p_ci.add_argument("--trusted-keys", required=True)
    p_ci.add_argument("--operator-id", required=True)
    p_ci.add_argument("--approval-token", required=True)
    p_ci.add_argument("--target", action="append", default=None)
    p_ci.add_argument("--workspace-dir", default=None)
    p_ci.add_argument("--regression-test", action="append", default=None)
    p_ci.add_argument("--fail-on-severity", default="HIGH")
    p_ci.add_argument("--allow-unpatched-findings", action="store_true")
    p_ci.add_argument("--sarif-out", default=None)
    p_ci.add_argument("--patch-out", default=None)
    p_ci.add_argument("--correlation-id", default=None)
    p_ci.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_ci.add_argument("--ops-log", default="logs/cli_python_ops.jsonl")
    p_ci.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_ci.set_defaults(func=_cmd_ci_gate)

    # ---- Phase 13: scope governance audit & GitHub Actions CI emitter ----
    p_insp = subparsers.add_parser(
        "inspect-scope",
        help="Audit a signed scope via C++ Guard for signature validity, TTL expiry, and exclusions.",
    )
    p_insp.add_argument("--scope-file", required=True)
    p_insp.add_argument("--trusted-keys", required=True)
    p_insp.add_argument("--operator-id", default="governance-auditor@crs-forge.local")
    p_insp.add_argument("--approval-token", default=None)
    p_insp.add_argument("--epoch-seconds", type=int, default=None)
    p_insp.add_argument("--warn-within-hours", type=int, default=72)
    p_insp.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_insp.set_defaults(func=_cmd_inspect_scope)

    p_init_ci = subparsers.add_parser(
        "init-ci",
        help="Generate a hardened GitHub Actions workflow wired to crs-forge ci-gate.",
    )
    p_init_ci.add_argument("--project-id", required=True)
    p_init_ci.add_argument("--workspace-dir", default=".")
    p_init_ci.add_argument("--fail-on-severity", default="HIGH")
    p_init_ci.add_argument("--python-version", default="3.10")
    p_init_ci.add_argument("--sarif-out", default="artifacts/crs-forge.sarif")
    p_init_ci.add_argument("--patch-out", default="artifacts/crs-forge.patch")
    p_init_ci.add_argument("--workflow-out", default=".github/workflows/crs-forge-gate.yml")
    p_init_ci.set_defaults(func=_cmd_init_ci)

    # ---- Phase 14: key rotation, revocation & compliance posture audit ----
    p_rot = subparsers.add_parser(
        "rotate-key",
        help="Generate a new ECDSA P-256 signing key and optionally revoke a superseded key_id.",
    )
    p_rot.add_argument("--new-key-id", required=True)
    p_rot.add_argument("--private-key", required=True)
    p_rot.add_argument("--trusted-keys", required=True)
    p_rot.add_argument("--retire-key-id", default=None)
    p_rot.add_argument("--reason", default="SCHEDULED_KEY_ROTATION")
    p_rot.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_rot.add_argument("--operator-id", default="security-admin@crs-forge.local")
    p_rot.set_defaults(func=_cmd_rotate_key)

    p_rev = subparsers.add_parser(
        "revoke-key",
        help="Revoke a signing key_id from trusted_keys.json and record revocation policy.",
    )
    p_rev.add_argument("--key-id", required=True)
    p_rev.add_argument("--trusted-keys", required=True)
    p_rev.add_argument("--reason", default="OPERATOR_REVOKED")
    p_rev.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_rev.add_argument("--operator-id", default="security-admin@crs-forge.local")
    p_rev.set_defaults(func=_cmd_revoke_key)

    p_pos = subparsers.add_parser(
        "audit-posture",
        help="Generate a unified security and compliance posture report across Guard, scopes, and releases.",
    )
    p_pos.add_argument("--trusted-keys", required=True)
    p_pos.add_argument("--scope-file", default=None)
    p_pos.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_pos.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_pos.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_pos.add_argument("--epoch-seconds", type=int, default=None)
    p_pos.add_argument("--warn-within-hours", type=int, default=72)
    p_pos.add_argument("--json-out", default=None)
    p_pos.add_argument("--md-out", default=None)
    p_pos.add_argument("--strict", action="store_true")
    p_pos.set_defaults(func=_cmd_audit_posture)

    # ---- Phase 15: batch gate, signed compliance evidence pack & GitLab CI ----
    p_batch = subparsers.add_parser(
        "batch-gate",
        help="Run crs-forge ci-gate across multiple workspace targets defined in a JSON manifest.",
    )
    p_batch.add_argument("--manifest", required=True)
    p_batch.add_argument("--trusted-keys", required=True)
    p_batch.add_argument("--operator-id", default="batch-ci@crs-forge.local")
    p_batch.add_argument("--approval-token", default="")
    p_batch.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_batch.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_batch.add_argument("--ops-log", default="logs/cli_guard_ops.jsonl")
    p_batch.add_argument("--report-out", default=None)
    p_batch.set_defaults(func=_cmd_batch_gate)

    p_exp_ev = subparsers.add_parser(
        "export-evidence",
        help="Export an ECDSA P-256 signed compliance and audit evidence bundle.",
    )
    p_exp_ev.add_argument("--bundle-id", required=True)
    p_exp_ev.add_argument("--key-id", required=True)
    p_exp_ev.add_argument("--private-key", required=True)
    p_exp_ev.add_argument("--trusted-keys", required=True)
    p_exp_ev.add_argument("--scope-file", default=None)
    p_exp_ev.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_exp_ev.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_exp_ev.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_exp_ev.add_argument("--operator-id", default="compliance-officer@crs-forge.local")
    p_exp_ev.add_argument("--out", required=True)
    p_exp_ev.set_defaults(func=_cmd_export_evidence)

    p_ver_ev = subparsers.add_parser(
        "verify-evidence",
        help="Verify the ECDSA P-256 signature of a signed compliance evidence bundle.",
    )
    p_ver_ev.add_argument("--evidence-file", required=True)
    p_ver_ev.add_argument("--trusted-keys", required=True)
    p_ver_ev.set_defaults(func=_cmd_verify_evidence)

    p_gl = subparsers.add_parser(
        "init-gitlab-ci",
        help="Generate a hardened .gitlab-ci.yml pipeline wired to crs-forge ci-gate.",
    )
    p_gl.add_argument("--project-id", required=True)
    p_gl.add_argument("--workspace-dir", default=".")
    p_gl.add_argument("--fail-on-severity", default="HIGH")
    p_gl.add_argument("--sarif-out", default="artifacts/crs-forge.sarif")
    p_gl.add_argument("--patch-out", default="artifacts/crs-forge.patch")
    p_gl.add_argument("--workflow-out", default=".gitlab-ci.yml")
    p_gl.set_defaults(func=_cmd_init_gitlab_ci)

    # ---- Phase 16: declarative policy-as-code, integrity watchdog & HTML dashboard ----
    p_pol = subparsers.add_parser(
        "policy-check",
        help="Evaluate a declarative JSON compliance policy against Guard posture and active scope.",
    )
    p_pol.add_argument("--policy-file", required=True)
    p_pol.add_argument("--trusted-keys", required=True)
    p_pol.add_argument("--scope-file", default=None)
    p_pol.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_pol.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_pol.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_pol.set_defaults(func=_cmd_policy_check)

    p_snap = subparsers.add_parser(
        "snapshot-integrity",
        help="Capture a SHA-256 baseline manifest of Guard DLL, keys, scopes, ledgers, and watched files.",
    )
    p_snap.add_argument("--baseline-id", required=True)
    p_snap.add_argument("--trusted-keys", required=True)
    p_snap.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_snap.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_snap.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_snap.add_argument("--scope-file", action="append", default=[])
    p_snap.add_argument("--watch-file", action="append", default=[])
    p_snap.add_argument("--skip-dll", action="store_true")
    p_snap.add_argument("--out", required=True)
    p_snap.set_defaults(func=_cmd_snapshot_integrity)

    p_vint = subparsers.add_parser(
        "verify-integrity",
        help="Verify live file digests and C++ Guard audit chain integrity against a baseline manifest.",
    )
    p_vint.add_argument("--baseline-file", required=True)
    p_vint.add_argument("--strict-audit-log", action="store_true")
    p_vint.set_defaults(func=_cmd_verify_integrity)

    p_dash = subparsers.add_parser(
        "export-dashboard",
        help="Render a self-contained HTML executive security posture and governance dashboard.",
    )
    p_dash.add_argument("--trusted-keys", required=True)
    p_dash.add_argument("--scope-file", default=None)
    p_dash.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_dash.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_dash.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_dash.add_argument("--out", required=True)
    p_dash.set_defaults(func=_cmd_export_dashboard)

    # ---- Phase 17: SIEM/CEF audit exporter, air-gapped transfer bundle & scope renewal ----
    p_siem = subparsers.add_parser(
        "export-siem",
        help="Verify C++ Guard audit chain and export entries in ArcSight CEF or ECS NDJSON format.",
    )
    p_siem.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_siem.add_argument("--trusted-keys", required=True)
    p_siem.add_argument("--format", choices=["cef", "ndjson"], default="cef")
    p_siem.add_argument("--since-index", type=int, default=0)
    p_siem.add_argument("--out", default=None)
    p_siem.set_defaults(func=_cmd_export_siem)

    p_pag = subparsers.add_parser(
        "pack-airgap",
        help="Package keys, signed scope, evidence pack, patch, and audit anchor into a SHA-256 .zip bundle.",
    )
    p_pag.add_argument("--bundle-id", required=True)
    p_pag.add_argument("--trusted-keys", required=True)
    p_pag.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_pag.add_argument("--scope-file", default=None)
    p_pag.add_argument("--evidence-file", default=None)
    p_pag.add_argument("--patch-file", default=None)
    p_pag.add_argument("--keyring-policy", default=None)
    p_pag.add_argument("--operator-id", default="airgap-packager@crs-forge.local")
    p_pag.add_argument("--out", required=True)
    p_pag.set_defaults(func=_cmd_pack_airgap)

    p_vag = subparsers.add_parser(
        "verify-airgap",
        help="Offline verify an air-gapped .zip transfer bundle against SHA-256 manifest and ECDSA signatures.",
    )
    p_vag.add_argument("--bundle-file", required=True)
    p_vag.set_defaults(func=_cmd_verify_airgap)

    p_ren = subparsers.add_parser(
        "propose-scope-renewal",
        help="Validate an active signed scope and generate a hardened least-privilege renewal proposal.",
    )
    p_ren.add_argument("--scope-file", required=True)
    p_ren.add_argument("--trusted-keys", required=True)
    p_ren.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_ren.add_argument("--new-scope-id", default=None)
    p_ren.add_argument("--ttl-days", type=int, default=30)
    p_ren.add_argument("--epoch-seconds", type=int, default=None)
    p_ren.add_argument("--out", default=None)
    p_ren.set_defaults(func=_cmd_propose_scope_renewal)

    p_fence = subparsers.add_parser("test-llm-fence", help="Verify prompt-injection neutralization on a code snippet.")
    p_fence.add_argument("--file-path", default="src/sample.py")
    p_fence.add_argument("--snippet", required=True)
    p_fence.set_defaults(func=_cmd_test_llm_fence)

    p_rt = subparsers.add_parser("redteam-bench", help="Run the 6-vector adversarial security benchmark.")
    p_rt.set_defaults(func=_cmd_redteam_bench)

    p_srv = subparsers.add_parser("serve", help="Start the FastAPI REST server and Operator Security Console Web UI.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)
    p_srv.add_argument("--trusted-keys", default=None)
    p_srv.add_argument("--audit-log", default="logs/api_guard_audit.jsonl")
    p_srv.add_argument("--ops-log", default="logs/python_ops.jsonl")
    p_srv.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_srv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())