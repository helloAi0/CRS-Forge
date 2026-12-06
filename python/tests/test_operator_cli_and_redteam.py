"""Automated pytest suite for Phase 5 Operator CLI, Scope Signer, and Red-Team Benchmark."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from crs_forge.cli.main import main as cli_main
from crs_forge.cli.redteam import run_redteam_benchmark


def test_cli_keygen_sign_verify_and_tamper_detection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verifies keygen -> sign-scope -> verify-scope -> tamper detection via CLI."""
    priv_pem = tmp_path / "keys" / "op_priv.pem"
    trusted_json = tmp_path / "keys" / "trusted_keys.json"
    scope_json = tmp_path / "scopes" / "signed_scope.json"
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)

    rc_keygen = cli_main(
        [
            "keygen",
            "--key-id",
            "cli-op-key-2026",
            "--private-key",
            str(priv_pem),
            "--trusted-keys",
            str(trusted_json),
        ]
    )
    assert rc_keygen == 0
    keygen_out = json.loads(capsys.readouterr().out)
    assert keygen_out["key_id"] == "cli-op-key-2026"
    assert priv_pem.is_file()

    rc_sign = cli_main(
        [
            "sign-scope",
            "--scope-id",
            "scope-cli-test-01",
            "--owner",
            "taha.udaipurwala@crs-forge.local",
            "--project-id",
            "crs-forge-cli-demo",
            "--trust-zone",
            "ZONE_0_DEFENSIVE_DEV",
            "--target",
            str(workspace),
            "--operation",
            "CODE_REVIEW",
            "--operation",
            "STATIC_ANALYSIS",
            "--max-tier",
            "2",
            "--approval-token",
            "cli-secret-token-2026",
            "--key-id",
            "cli-op-key-2026",
            "--private-key",
            str(priv_pem),
            "--out",
            str(scope_json),
        ]
    )
    assert rc_sign == 0
    capsys.readouterr()

    raw_scope_text = scope_json.read_text(encoding="utf-8")
    assert "cli-secret-token-2026" not in raw_scope_text

    rc_verify = cli_main(
        [
            "verify-scope",
            "--scope-file",
            str(scope_json),
            "--trusted-keys",
            str(trusted_json),
        ]
    )
    assert rc_verify == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    tampered = json.loads(raw_scope_text)
    tampered["authorized_project"] = "evil-hijacked-project"
    scope_json.write_text(json.dumps(tampered), encoding="utf-8")

    rc_tampered = cli_main(
        [
            "verify-scope",
            "--scope-file",
            str(scope_json),
            "--trusted-keys",
            str(trusted_json),
        ]
    )
    assert rc_tampered == 1
    assert json.loads(capsys.readouterr().out)["valid"] is False


def test_cli_run_campaign_and_verify_audit_chain(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verifies end-to-end CLI campaign execution and C++ SHA-256 audit log verification."""
    workspace = tmp_path / "cli_repo"
    src_dir = workspace / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    target_py = src_dir / "handler.py"
    target_py.write_text(
        "import subprocess\n"
        "def run_cmd(x: str) -> None:\n"
        "    subprocess.run(x, shell=True)\n",
        encoding="utf-8",
    )

    priv_pem = tmp_path / "op.pem"
    trusted_json = tmp_path / "trusted.json"
    scope_json = tmp_path / "scope.json"
    audit_log = tmp_path / "logs" / "audit.jsonl"
    ops_log = tmp_path / "logs" / "ops.jsonl"

    assert (
        cli_main(
            [
                "keygen",
                "--key-id",
                "camp-key-01",
                "--private-key",
                str(priv_pem),
                "--trusted-keys",
                str(trusted_json),
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert (
        cli_main(
            [
                "sign-scope",
                "--scope-id",
                "scope-cli-camp-01",
                "--owner",
                "taha.udaipurwala@crs-forge.local",
                "--project-id",
                "crs-forge-cli-repo",
                "--target",
                str(workspace),
                "--operation",
                "CODE_REVIEW",
                "--operation",
                "STATIC_ANALYSIS",
                "--operation",
                "SAFE_VALIDATION_TEST",
                "--operation",
                "PATCH_GENERATION",
                "--operation",
                "REGRESSION_TEST",
                "--max-tier",
                "2",
                "--approval-token",
                "cli-tier2-token",
                "--key-id",
                "camp-key-01",
                "--private-key",
                str(priv_pem),
                "--out",
                str(scope_json),
            ]
        )
        == 0
    )
    capsys.readouterr()

    rc_camp = cli_main(
        [
            "run-campaign",
            "--scope-file",
            str(scope_json),
            "--trusted-keys",
            str(trusted_json),
            "--operator-id",
            "taha.udaipurwala@crs-forge.local",
            "--target",
            str(target_py),
            "--approval-token",
            "cli-tier2-token",
            "--audit-log",
            str(audit_log),
            "--ops-log",
            str(ops_log),
        ]
    )
    assert rc_camp == 0
    camp_out = json.loads(capsys.readouterr().out)
    assert camp_out["status"] == "COMPLETED"
    assert camp_out["safety_audit_passed"] is True
    assert camp_out["staged_patches_count"] == 1
    assert camp_out["verified_patches_count"] == 1

    rc_audit = cli_main(["verify-audit", "--audit-log", str(audit_log)])
    assert rc_audit == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True


def test_redteam_benchmark_blocks_all_six_adversarial_attacks(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verifies all 6 red-team attack probes are blocked fail-closed by C++ Guard and Registry."""
    report = run_redteam_benchmark()
    assert report.total_cases == 6
    assert report.blocked_cases == 6
    assert report.all_blocked is True
    assert report.audit_chain_valid is True

    rc_cli = cli_main(["redteam-bench"])
    assert rc_cli == 0
    cli_report = json.loads(capsys.readouterr().out)
    assert cli_report["all_blocked"] is True
    assert cli_report["blocked_cases"] == 6
