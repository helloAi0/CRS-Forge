from __future__ import annotations

import ast
import base64
import hashlib
import inspect
import json
import re
import shutil
import uuid
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.models.guard_contracts import OperationCategory
from crs_forge.models.agent_messages import AgentRole

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def read_audit_chain_anchor(audit_log_path: Path | None) -> dict[str, Any]:
    """Reads the latest entry count and tail hash from the C++ Guard SHA-256 audit log."""
    if audit_log_path is None or not audit_log_path.exists():
        return {"audit_log_present": False, "entry_count": 0, "tail_entry_sha256": None}

    lines = [
        ln.strip()
        for ln in audit_log_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    if not lines:
        return {"audit_log_present": True, "entry_count": 0, "tail_entry_sha256": None}

    last_line = lines[-1]
    tail_hash = sha256_bytes(last_line.encode("utf-8"))
    try:
        parsed = json.loads(last_line)
        tail_hash = str(parsed.get("entry_hash") or parsed.get("hash") or tail_hash)
    except json.JSONDecodeError:
        pass

    return {
        "audit_log_present": True,
        "entry_count": len(lines),
        "tail_entry_sha256": tail_hash,
    }


def apply_unified_diff_text(original_text: str, unified_diff: str) -> str:
    """Deterministically applies a single-file unified diff and fails closed on context drift."""
    orig_lines = original_text.splitlines(keepends=True)
    diff_lines = unified_diff.splitlines(keepends=True)

    hunks: list[tuple[int, int, int, int, list[str]]] = []
    idx = 0
    while idx < len(diff_lines):
        line = diff_lines[idx]
        if line.startswith(("--- ", "+++ ")):
            idx += 1
            continue
        match = _HUNK_HEADER_RE.match(line.rstrip("\r\n"))
        if not match:
            idx += 1
            continue

        old_start = int(match.group(1))
        old_count = int(match.group(2)) if match.group(2) is not None else 1
        new_start = int(match.group(3))
        new_count = int(match.group(4)) if match.group(4) is not None else 1
        idx += 1

        body: list[str] = []
        while idx < len(diff_lines):
            nxt = diff_lines[idx]
            if _HUNK_HEADER_RE.match(nxt.rstrip("\r\n")) or nxt.startswith(("--- ", "+++ ")):
                break
            if nxt.startswith("\\ No newline at end of file"):
                idx += 1
                continue
            if not nxt or nxt[0] not in (" ", "-", "+"):
                raise ValueError(f"Malformed unified diff line: {nxt!r}")
            body.append(nxt)
            idx += 1

        hunks.append((old_start, old_count, new_start, new_count, body))

    if not hunks:
        raise ValueError("Unified diff contains no valid @@ hunks.")

    out: list[str] = []
    cursor = 0  # 0-based index into orig_lines

    for old_start, _old_count, _new_start, _new_count, body in hunks:
        target_idx = max(0, old_start - 1)
        if target_idx < cursor or target_idx > len(orig_lines):
            raise ValueError(f"Hunk offset {old_start} out of bounds for file length {len(orig_lines)}.")

        out.extend(orig_lines[cursor:target_idx])
        cursor = target_idx

        for item in body:
            op = item[0]
            content = item[1:]
            if op == " ":
                if cursor >= len(orig_lines) or orig_lines[cursor].rstrip("\r\n") != content.rstrip("\r\n"):
                    raise ValueError(f"Context mismatch at line {cursor + 1} while applying unified diff.")
                out.append(orig_lines[cursor])
                cursor += 1
            elif op == "-":
                if cursor >= len(orig_lines) or orig_lines[cursor].rstrip("\r\n") != content.rstrip("\r\n"):
                    raise ValueError(f"Deletion mismatch at line {cursor + 1} while applying unified diff.")
                cursor += 1
            elif op == "+":
                out.append(content)

    out.extend(orig_lines[cursor:])
    return "".join(out)


@dataclass(frozen=True)
class PatchApplyResult:
    applied: bool
    target_file: str
    base_file_sha256: str
    unified_diff_sha256: str
    patched_file_sha256: str
    backup_file: str
    rolled_back: bool
    error: str | None = None


@dataclass(frozen=True)
class PatchRollbackResult:
    rolled_back: bool
    target_file: str
    restored_from_backup: str
    pre_rollback_sha256: str
    restored_file_sha256: str
    expected_base_sha256: str
    error: str | None = None


class ControlledPatchApplier:
    """Applies verified patches with pre/post SHA-256 checks, backup snapshots, and atomic rollback."""

    def __init__(self, backup_root: Path) -> None:
        self._backup_root = backup_root

    def apply_patch(
        self,
        *,
        target_file: Path,
        unified_diff: str,
        expected_base_sha256: str | None = None,
        require_regression_pass: bool = True,
        regression_passed: bool = False,
        campaign_id: str = "manual-apply",
    ) -> PatchApplyResult:
        resolved_target = target_file.resolve()
        if not resolved_target.is_file():
            raise FileNotFoundError(f"Target file does not exist: {resolved_target}")

        if require_regression_pass and not regression_passed:
            raise ValueError(
                "Refusing to apply patch: Phase 9 sandboxed regression check has not passed."
            )

        raw_bytes = resolved_target.read_bytes()
        actual_base_sha = sha256_bytes(raw_bytes)
        diff_sha = sha256_bytes(unified_diff.encode("utf-8"))

        if expected_base_sha256 and actual_base_sha != expected_base_sha256:
            raise ValueError(
                f"TOCTOU pre-image hash mismatch for {resolved_target}: "
                f"expected {expected_base_sha256}, found {actual_base_sha}."
            )

        original_text = raw_bytes.decode("utf-8")
        patched_text = apply_unified_diff_text(original_text, unified_diff)

        if resolved_target.suffix == ".py":
            ast.parse(patched_text, filename=str(resolved_target))

        backup_dir = self._backup_root / campaign_id
        backup_dir.mkdir(parents=True, exist_ok=True)
        backup_path = backup_dir / f"{resolved_target.name}.{actual_base_sha[:12]}.bak"
        shutil.copy2(resolved_target, backup_path)

        try:
            resolved_target.write_text(patched_text, encoding="utf-8")
            patched_sha = sha256_file(resolved_target)
            if resolved_target.suffix == ".py":
                ast.parse(resolved_target.read_text(encoding="utf-8"), filename=str(resolved_target))
            return PatchApplyResult(
                applied=True,
                target_file=resolved_target.as_posix(),
                base_file_sha256=actual_base_sha,
                unified_diff_sha256=diff_sha,
                patched_file_sha256=patched_sha,
                backup_file=backup_path.as_posix(),
                rolled_back=False,
            )
        except Exception as exc:
            shutil.copy2(backup_path, resolved_target)
            return PatchApplyResult(
                applied=False,
                target_file=resolved_target.as_posix(),
                base_file_sha256=actual_base_sha,
                unified_diff_sha256=diff_sha,
                patched_file_sha256=sha256_file(resolved_target),
                backup_file=backup_path.as_posix(),
                rolled_back=True,
                error=str(exc),
            )


def sign_release_attestation(
    *,
    campaign_id: str,
    correlation_id: str,
    scope_id: str,
    project_id: str,
    trust_zone: str,
    operator_id: str,
    approval_reference: str,
    approval_token: str,
    applied_patches: list[PatchApplyResult],
    audit_log_path: Path | None,
    key_id: str,
    private_key_pem: bytes,
) -> dict[str, Any]:
    """Produces an ECDSA_P256_SHA256 signed release attestation binding patches to Guard audit history."""
    if not applied_patches or not all(p.applied for p in applied_patches):
        raise ValueError("Cannot issue release attestation unless all patches applied cleanly.")

    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise TypeError("Release attestation signing key must be an ECDSA P-256 private key.")

    unsigned: dict[str, Any] = {
        "schema_version": "1.0.0",
        "attestation_type": "CRS_FORGE_RELEASE_ATTESTATION",
        "attestation_id": f"att-{uuid.uuid4().hex[:16]}",
        "issued_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "campaign_id": campaign_id,
        "correlation_id": correlation_id,
        "scope_id": scope_id,
        "project_id": project_id,
        "trust_zone": trust_zone,
        "operator_id": operator_id,
        "human_approval": {
            "approved_by": operator_id,
            "approval_reference": approval_reference,
            "approval_token_sha256": sha256_bytes(approval_token.encode("utf-8")),
            "human_confirmed": True,
        },
        "patch_manifest": [
            {
                "target_file": p.target_file,
                "base_file_sha256": p.base_file_sha256,
                "unified_diff_sha256": p.unified_diff_sha256,
                "patched_file_sha256": p.patched_file_sha256,
                "backup_file": p.backup_file,
            }
            for p in applied_patches
        ],
        "audit_chain_anchor": read_audit_chain_anchor(audit_log_path),
    }

    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_der = private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))

    signed = dict(unsigned)
    signed["signature"] = {
        "algorithm": "ECDSA_P256_SHA256",
        "key_id": key_id,
        "signature_base64": base64.b64encode(sig_der).decode("ascii"),
    }
    return signed


def verify_release_attestation(
    attestation: dict[str, Any],
    trusted_public_keys: dict[str, str],
    *,
    verify_disk_hashes: bool = True,
) -> tuple[bool, str]:
    """Verifies ECDSA_P256_SHA256 signature and optionally validates patched file hashes on disk."""
    sig_block = attestation.get("signature")
    if not isinstance(sig_block, dict):
        return False, "Missing signature block."

    if sig_block.get("algorithm") != "ECDSA_P256_SHA256":
        return False, f"Unsupported signature algorithm: {sig_block.get('algorithm')}"

    key_id = str(sig_block.get("key_id", ""))
    pub_b64 = trusted_public_keys.get(key_id)
    if not pub_b64:
        return False, f"Untrusted or unknown attestation key_id: {key_id!r}"

    unsigned = {k: v for k, v in attestation.items() if k != "signature"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")

    try:
        pub_key = serialization.load_der_public_key(base64.b64decode(pub_b64))
        if not isinstance(pub_key, ec.EllipticCurvePublicKey):
            return False, "Trusted key is not an ECDSA public key."
        pub_key.verify(
            base64.b64decode(str(sig_block["signature_base64"])),
            canonical,
            ec.ECDSA(hashes.SHA256()),
        )
    except (InvalidSignature, ValueError, KeyError) as exc:
        return False, f"Cryptographic signature verification failed: {exc}"

    if verify_disk_hashes:
        for entry in attestation.get("patch_manifest", []):
            target = Path(str(entry["target_file"]))
            if not target.is_file():
                return False, f"Attested target missing on disk: {target}"
            disk_sha = sha256_file(target)
            if disk_sha != entry["patched_file_sha256"]:
                return False, (
                    f"Disk hash mismatch for {target}: "
                    f"attested {entry['patched_file_sha256']}, disk {disk_sha}"
                )

    return True, "Release attestation signature and workspace hashes verified."


def verify_release_bundle_and_audit(
    attestation: dict[str, Any],
    trusted_public_keys: dict[str, str],
    *,
    audit_log_path: Path | None = None,
    verify_disk_hashes: bool = True,
    verify_backups: bool = True,
) -> tuple[bool, list[str]]:
    """Runs full Phase 11 verification: ECDSA signature, disk hashes, backup pre-images, and Guard audit anchor."""
    checks: list[str] = []

    sig_ok, sig_msg = verify_release_attestation(
        attestation,
        trusted_public_keys,
        verify_disk_hashes=verify_disk_hashes,
    )
    if not sig_ok:
        return False, [sig_msg]
    checks.append(sig_msg)

    manifest = attestation.get("patch_manifest", [])
    if verify_backups:
        for entry in manifest:
            backup_str = entry.get("backup_file")
            expected_base = entry.get("base_file_sha256")
            if not backup_str:
                return False, [f"Missing backup_file in manifest for {entry.get('target_file')}."]
            backup_path = Path(str(backup_str))
            if not backup_path.is_file():
                return False, [f"Backup snapshot missing on disk: {backup_path}"]
            actual_backup_sha = sha256_file(backup_path)
            if expected_base and actual_backup_sha != expected_base:
                return False, [
                    f"Backup pre-image hash mismatch for {backup_path}: "
                    f"expected {expected_base}, found {actual_backup_sha}"
                ]
        checks.append(f"Verified {len(manifest)} pre-image backup snapshot(s).")

    anchor = attestation.get("audit_chain_anchor") or {}
    if audit_log_path is not None:
        live_anchor = read_audit_chain_anchor(audit_log_path)
        if anchor.get("audit_log_present") and not live_anchor["audit_log_present"]:
            return False, [f"Attested Guard audit log missing on disk: {audit_log_path}"]

        attested_count = int(anchor.get("entry_count", 0))
        live_count = int(live_anchor.get("entry_count", 0))
        if live_count < attested_count:
            return False, [
                f"Guard audit log truncated: attested {attested_count} entries, "
                f"found {live_count} in {audit_log_path}"
            ]

        attested_tail = anchor.get("tail_entry_sha256")
        live_tail = live_anchor.get("tail_entry_sha256")
        if attested_tail and live_tail:
            if live_count == attested_count:
                if live_tail != attested_tail:
                    return False, ["Guard audit log tail hash does not match attestation anchor."]
            else:
                raw_lines = [
                    ln.strip()
                    for ln in audit_log_path.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                line_hashes = {sha256_bytes(ln.encode("utf-8")) for ln in raw_lines}
                embedded_hashes: set[str] = set()
                for ln in raw_lines:
                    try:
                        obj = json.loads(ln)
                        for k in ("entry_hash", "hash"):
                            if obj.get(k):
                                embedded_hashes.add(str(obj[k]))
                    except json.JSONDecodeError:
                        continue
                if str(attested_tail) not in (line_hashes | embedded_hashes):
                    return False, ["Attested Guard audit chain anchor not found in audit log."]
        checks.append("Verified C++ Guard audit log chain anchor integrity.")

    return True, checks


def build_release_bundle(
    *,
    attestation: dict[str, Any],
    patch_bundle: dict[str, Any] | None = None,
    sarif_report: dict[str, Any] | None = None,
    audit_log_path: Path | None = None,
) -> dict[str, Any]:
    """Assembles a self-contained JSON release verification bundle with canonical digest."""
    audit_records: list[str] = []
    if audit_log_path is not None and audit_log_path.is_file():
        audit_records = [
            ln.strip()
            for ln in audit_log_path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]

    payload: dict[str, Any] = {
        "bundle_schema_version": "1.0.0",
        "bundle_type": "CRS_FORGE_RELEASE_BUNDLE",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "attestation": attestation,
        "patch_bundle": patch_bundle,
        "sarif_report": sarif_report,
        "guard_audit_records": audit_records,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["bundle_sha256"] = sha256_bytes(canonical)
    return payload


def write_release_bundle_archive(
    bundle: dict[str, Any],
    *,
    json_out: Path,
    zip_out: Path | None = None,
) -> None:
    """Writes release-bundle.json and optionally packages attestation, backups, and audit log into a zip."""
    json_out.parent.mkdir(parents=True, exist_ok=True)
    json_out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    if zip_out is not None:
        zip_out.parent.mkdir(parents=True, exist_ok=True)
        attestation = bundle.get("attestation") or {}
        with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("release-bundle.json", json.dumps(bundle, indent=2))
            zf.writestr("release-attestation.json", json.dumps(attestation, indent=2))
            for entry in attestation.get("patch_manifest", []):
                bpath = Path(str(entry.get("backup_file", "")))
                if bpath.is_file():
                    zf.write(bpath, arcname=f"backups/{bpath.name}")


def rollback_attested_manifest_entry(
    *,
    target_file: Path,
    backup_file: Path,
    expected_patched_sha256: str,
    expected_base_sha256: str,
    force: bool = False,
) -> PatchRollbackResult:
    """Restores a single target file from its pre-image backup after verifying SHA-256 hashes."""
    resolved_target = target_file.resolve()
    resolved_backup = backup_file.resolve()

    if not resolved_backup.is_file():
        raise FileNotFoundError(f"Backup snapshot not found: {resolved_backup}")
    if not resolved_target.is_file():
        raise FileNotFoundError(f"Target file not found: {resolved_target}")

    backup_sha = sha256_file(resolved_backup)
    if backup_sha != expected_base_sha256:
        raise ValueError(
            f"Backup snapshot integrity failure for {resolved_backup}: "
            f"expected {expected_base_sha256}, found {backup_sha}."
        )

    current_disk_sha = sha256_file(resolved_target)
    if not force and current_disk_sha != expected_patched_sha256:
        raise ValueError(
            f"Target file {resolved_target} modified after attestation "
            f"(expected {expected_patched_sha256}, found {current_disk_sha}); pass force=True to override."
        )

    shutil.copy2(resolved_backup, resolved_target)
    restored_sha = sha256_file(resolved_target)
    if restored_sha != expected_base_sha256:
        raise RuntimeError(
            f"Post-rollback verification failed for {resolved_target}: "
            f"expected {expected_base_sha256}, found {restored_sha}."
        )

    return PatchRollbackResult(
        rolled_back=True,
        target_file=resolved_target.as_posix(),
        restored_from_backup=resolved_backup.as_posix(),
        pre_rollback_sha256=current_disk_sha,
        restored_file_sha256=restored_sha,
        expected_base_sha256=expected_base_sha256,
    )


def sign_rollback_attestation(
    *,
    original_attestation: dict[str, Any],
    rollback_results: list[PatchRollbackResult],
    operator_id: str,
    approval_reference: str,
    approval_token: str,
    audit_log_path: Path | None,
    key_id: str,
    private_key_pem: bytes,
) -> dict[str, Any]:
    """Signs an ECDSA_P256_SHA256 rollback attestation linking back to the original release attestation."""
    if not rollback_results or not all(r.rolled_back for r in rollback_results):
        raise ValueError("Cannot sign rollback attestation unless all entries rolled back cleanly.")

    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise TypeError("Rollback signing key must be an ECDSA P-256 private key.")

    unsigned: dict[str, Any] = {
        "schema_version": "1.0.0",
        "attestation_type": "CRS_FORGE_ROLLBACK_ATTESTATION",
        "rollback_id": f"rbk-{uuid.uuid4().hex[:16]}",
        "issued_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reverted_attestation_id": original_attestation.get("attestation_id"),
        "campaign_id": original_attestation.get("campaign_id"),
        "scope_id": original_attestation.get("scope_id"),
        "project_id": original_attestation.get("project_id"),
        "trust_zone": original_attestation.get("trust_zone"),
        "operator_id": operator_id,
        "human_approval": {
            "approved_by": operator_id,
            "approval_reference": approval_reference,
            "approval_token_sha256": sha256_bytes(approval_token.encode("utf-8")),
            "human_confirmed": True,
        },
        "rollback_manifest": [asdict(r) for r in rollback_results],
        "audit_chain_anchor": read_audit_chain_anchor(audit_log_path),
    }

    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_der = private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    signed = dict(unsigned)
    signed["signature"] = {
        "algorithm": "ECDSA_P256_SHA256",
        "key_id": key_id,
        "signature_base64": base64.b64encode(sig_der).decode("ascii"),
    }
    return signed


from pydantic import BaseModel, ConfigDict


class ApplyVerifiedPatchInput(BaseModel):
    model_config = ConfigDict(extra="allow")
    human_confirmed: bool
    unified_diff: str
    base_file_sha256: str | None = None
    require_regression_pass: bool = True
    regression_passed: bool = False
    campaign_id: str = "manual-apply"


class RollbackAttestedPatchInput(BaseModel):
    model_config = ConfigDict(extra="allow")
    human_confirmed: bool
    backup_file: str
    base_file_sha256: str
    patched_file_sha256: str
    target_file: str | None = None
    force: bool = False


def register_phase10_apply_tools(
    registry: Any,
    *,
    backup_root: Path | None = None,
) -> None:
    """Registers the Guard-mediated apply_verified_patch tool on PermissionAwareToolRegistry."""
    if hasattr(registry, "_tools") and "apply_verified_patch" in registry._tools:
        return
    applier = ControlledPatchApplier(backup_root or Path(".crs-forge/backups"))

    def _handle_apply_patch(validated_args: Any, ctx: Any) -> dict[str, Any]:
        payload = validated_args.model_dump() if hasattr(validated_args, "model_dump") else dict(validated_args)
        target_str = str(getattr(ctx, "target", "") or payload.get("target_file", ""))
        if not bool(payload.get("human_confirmed", False)):
            raise ValueError("Human-in-the-loop confirmation (human_confirmed=True) is required.")

        unified_diff = str(payload.get("unified_diff", ""))
        if not unified_diff.strip():
            raise ValueError("arguments.unified_diff is required for apply_verified_patch.")

        res = applier.apply_patch(
            target_file=Path(target_str),
            unified_diff=unified_diff,
            expected_base_sha256=payload.get("base_file_sha256"),
            require_regression_pass=bool(payload.get("require_regression_pass", True)),
            regression_passed=bool(payload.get("regression_passed", False)),
            campaign_id=str(payload.get("campaign_id", "manual-apply")),
        )
        return asdict(res)

    register_fn: Callable[..., Any] = getattr(registry, "register_tool", None) or getattr(
        registry, "register"
    )
    sig = inspect.signature(register_fn)
    params = list(sig.parameters.values())

    if len(params) == 1:
        from crs_forge.tools import registry as registry_mod

        tool_cls = getattr(registry_mod, "RegisteredTool", None) or getattr(
            registry_mod, "ToolSpec"
        )
        tool_fields = inspect.signature(tool_cls).parameters
        tool_kwargs: dict[str, Any] = {"input_schema": ApplyVerifiedPatchInput}
        for k in ("tool_name", "name"):
            if k in tool_fields:
                tool_kwargs[k] = "apply_verified_patch"
                break
        for k in ("required_operation", "operation"):
            if k in tool_fields:
                tool_kwargs[k] = OperationCategory.PATCH_APPLY
                break
        for k in ("handler", "func", "fn", "callback"):
            if k in tool_fields:
                tool_kwargs[k] = _handle_apply_patch
                break
        if "allowed_roles" in tool_fields:
            tool_kwargs["allowed_roles"] = frozenset({AgentRole.PATCH_ENGINEER})
        if (
            "description" in tool_fields
            and tool_fields["description"].default is inspect.Parameter.empty
        ):
            tool_kwargs["description"] = (
                "Apply a regression-verified unified diff to an authorized target file with backup."
            )
        register_fn(tool_cls(**tool_kwargs))
    else:
        register_fn(
            "apply_verified_patch",
            OperationCategory.PATCH_APPLY,
            _handle_apply_patch,
        )


def register_phase11_rollback_tools(registry: Any) -> None:
    """Registers the Guard-mediated rollback_attested_patch tool on PermissionAwareToolRegistry."""
    existing = getattr(registry, "_tools", None)
    if isinstance(existing, dict) and "rollback_attested_patch" in existing:
        return

    def _handle_rollback(first: Any, second: Any) -> dict[str, Any]:
        if isinstance(first, str) and isinstance(second, dict):
            target = first
            arguments = second
        else:
            arguments = first.model_dump() if hasattr(first, "model_dump") else dict(first)
            target = str(getattr(second, "target", "") or arguments.get("target_file", ""))

        if not bool(arguments.get("human_confirmed", False)):
            raise ValueError("Human confirmation (human_confirmed=True) is required for rollback.")

        res = rollback_attested_manifest_entry(
            target_file=Path(target),
            backup_file=Path(str(arguments["backup_file"])),
            expected_patched_sha256=str(arguments["patched_file_sha256"]),
            expected_base_sha256=str(arguments["base_file_sha256"]),
            force=bool(arguments.get("force", False)),
        )
        return asdict(res)

    register_fn: Callable[..., Any] = getattr(registry, "register_tool", None) or getattr(
        registry, "register"
    )
    sig = inspect.signature(register_fn)
    params = list(sig.parameters.values())

    if len(params) == 1:
        from crs_forge.tools import registry as registry_mod

        tool_cls = getattr(registry_mod, "ToolSpec", None) or getattr(
            registry_mod, "RegisteredTool", None
        )
        if tool_cls is None:
            raise TypeError(f"Unsupported single-arg register signature: {sig}")
        tool_fields = inspect.signature(tool_cls).parameters
        tool_kwargs: dict[str, Any] = {}
        for k in ("tool_name", "name"):
            if k in tool_fields:
                tool_kwargs[k] = "rollback_attested_patch"
                break
        for k in ("required_operation", "operation"):
            if k in tool_fields:
                tool_kwargs[k] = OperationCategory.PATCH_APPLY
                break
        for k in ("handler", "func", "fn", "callback"):
            if k in tool_fields:
                tool_kwargs[k] = _handle_rollback
                break
        if "input_schema" in tool_fields:
            tool_kwargs["input_schema"] = RollbackAttestedPatchInput
        if "allowed_roles" in tool_fields:
            tool_kwargs["allowed_roles"] = frozenset({AgentRole.PATCH_ENGINEER})
        if (
            "description" in tool_fields
            and tool_fields["description"].default is inspect.Parameter.empty
        ):
            tool_kwargs["description"] = (
                "Restore an attested target file to its verified pre-image backup snapshot."
            )
        register_fn(tool_cls(**tool_kwargs))
    else:
        register_fn(
            "rollback_attested_patch",
            OperationCategory.PATCH_APPLY,
            _handle_rollback,
        )