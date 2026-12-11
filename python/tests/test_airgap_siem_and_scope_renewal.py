from __future__ import annotations

import json
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main


def test_phase17_airgap_bundle_siem_cef_export_and_scope_renewal(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "p17_repo"
    repo.mkdir()
    app_py = repo / "app.py"
    app_py.write_text("def status() -> str:\n    return 'ok'\n", encoding="utf-8")

    priv_pem = tmp_path / "p17.pem"
    trusted_json = tmp_path / "p17_trusted.json"
    scope_json = tmp_path / "p17_scope.json"
    evidence_json = tmp_path / "p17_evidence.json"
    airgap_zip = tmp_path / "p17_airgap_bundle.zip"
    tampered_zip = tmp_path / "p17_airgap_tampered.zip"
    siem_cef = tmp_path / "p17_audit.cef"
    renewal_json = tmp_path / "p17_renewal_proposal.json"
    audit_log = tmp_path / "p17_audit.jsonl"
    ops_log = tmp_path / "p17_ops.jsonl"
    db_path = tmp_path / "p17.sqlite3"

    assert cli_main([
        "keygen",
        "--key-id", "p17-key-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # Sign scope without exclusions so propose-scope-renewal demonstrates auto-hardening
    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p17-20261212",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p17",
        "--target", str(repo),
        "--operation", "CODE_REVIEW",
        "--max-tier", "1",
        "--key-id", "p17-key-01",
        "--private-key", str(priv_pem),
        "--out", str(scope_json),
    ]) == 0
    capsys.readouterr()

    # 1. Propose least-privilege scope renewal (writes audit record and hardens exclusions)
    assert cli_main([
        "propose-scope-renewal",
        "--scope-file", str(scope_json),
        "--trusted-keys", str(trusted_json),
        "--audit-log", str(audit_log),
        "--new-scope-id", "scope-p17-renewed-v2",
        "--ttl-days", "14",
        "--out", str(renewal_json),
    ]) == 0
    renewal_out = json.loads(capsys.readouterr().out)
    assert renewal_out["proposed_scope_id"] == "scope-p17-renewed-v2"
    assert "signature" not in renewal_out["proposed_scope"]
    assert any(".env" in ex for ex in renewal_out["proposed_scope"]["excluded_targets"])

    # 2. Export SIEM CEF stream from C++ Guard audit log
    assert cli_main([
        "export-siem",
        "--audit-log", str(audit_log),
        "--trusted-keys", str(trusted_json),
        "--format", "cef",
        "--since-index", "0",
        "--out", str(siem_cef),
    ]) == 0
    siem_meta = json.loads(capsys.readouterr().out)
    assert siem_meta["exported_count"] >= 1
    cef_text = siem_cef.read_text(encoding="utf-8")
    assert cef_text.startswith("CEF:0|CRS-Forge|CppGuardFFI|1.0|")
    assert "scope-p17-20261212" in cef_text

    # 3. Export signed compliance evidence pack and bundle everything into an air-gap .zip archive
    assert cli_main([
        "export-evidence",
        "--bundle-id", "ev-p17-20261212",
        "--key-id", "p17-key-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
        "--scope-file", str(scope_json),
        "--audit-log", str(audit_log),
        "--db-path", str(db_path),
        "--out", str(evidence_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "pack-airgap",
        "--bundle-id", "ag-p17-20261212",
        "--trusted-keys", str(trusted_json),
        "--audit-log", str(audit_log),
        "--scope-file", str(scope_json),
        "--evidence-file", str(evidence_json),
        "--out", str(airgap_zip),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "verify-airgap",
        "--bundle-file", str(airgap_zip),
    ]) == 0
    ver_ag = json.loads(capsys.readouterr().out)
    assert ver_ag["valid"] is True
    assert ver_ag["evidence_signature_valid"] is True

    # 4. Tamper with archived evidence_pack.json inside the .zip and confirm fail-closed rejection
    with zipfile.ZipFile(airgap_zip, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "evidence_pack.json":
                ev_obj = json.loads(data.decode("utf-8"))
                ev_obj["posture_report"]["posture_score"] = 1000
                data = json.dumps(ev_obj).encode("utf-8")
            zout.writestr(item, data)

    assert cli_main([
        "verify-airgap",
        "--bundle-file", str(tampered_zip),
    ]) == 1
    capsys.readouterr()

    # 5. FastAPI SIEM & scope renewal endpoints
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        siem_res = client.get("/api/v1/audit/siem", params={"format": "ndjson", "since_index": 0})
        assert siem_res.status_code == 200
        assert siem_res.json()["audit_chain_valid"] is True
        assert siem_res.json()["exported_count"] >= 1

        ren_res = client.post(
            "/api/v1/governance/propose-renewal",
            json={
                "raw_scope_json": scope_json.read_text(encoding="utf-8"),
                "new_scope_id": "scope-p17-api-renew",
                "ttl_days": 7,
            },
        )
        assert ren_res.status_code == 200
        assert ren_res.json()["proposed_scope_id"] == "scope-p17-api-renew"