"""Command-line operator interface for CRS-Forge."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from dataclasses import asdict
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

        serialized_patches = [p.model_dump(mode="json") for p in orch_res.staged_patches]
        regression_passed: Optional[bool] = None

        if normalized_reg_tests and serialized_patches:
            all_passed = True
            for sp in serialized_patches:
                if not sp.get("verified"):
                    continue
                reg_res = registry.invoke(
                    tool_name="run_sandboxed_regression",
                    agent_id="cli-patch-verifier-01",
                    agent_role=AgentRole.PATCH_VERIFIER,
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
                )
                if reg_res.executed:
                    if not reg_res.output.get("passed", False):
                        all_passed = False
                        sp["verified"] = False
                else:
                    extra_rejections += 1
                    all_passed = False
                    sp["verified"] = False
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
        description="CRS-Forge Operator CLI — Signed Scope Management, Audit Verification, Campaigns & Web Console",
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
