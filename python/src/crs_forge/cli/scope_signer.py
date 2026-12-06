"""ECDSA P-256 key generation, canonical scope signing, and offline signature verification."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.models.guard_contracts import OperationCategory, TrustZone


@dataclass(frozen=True)
class KeyGenerationResult:
    """Paths and metadata produced when generating an ECDSA P-256 operator keypair."""

    key_id: str
    private_key_path: str
    trusted_keys_path: str
    public_key_spki_b64: str


def generate_ecdsa_p256_keypair(
    *,
    key_id: str,
    private_key_path: str | Path,
    trusted_keys_path: str | Path,
) -> KeyGenerationResult:
    """Generates an NIST P-256 private key PEM and updates a trusted_keys.json registry."""
    if not key_id or not key_id.strip():
        raise ValueError("key_id must be non-empty.")

    priv_path = Path(private_key_path)
    pub_registry_path = Path(trusted_keys_path)
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_registry_path.parent.mkdir(parents=True, exist_ok=True)

    private_key = ec.generate_private_key(ec.SECP256R1())
    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    priv_path.write_bytes(pem_bytes)

    spki_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_b64 = base64.b64encode(spki_der).decode("ascii")

    existing: dict[str, str] = {}
    if pub_registry_path.is_file():
        loaded = json.loads(pub_registry_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Existing trusted keys file is not a JSON object: {pub_registry_path}")
        existing = {str(k): str(v) for k, v in loaded.items()}

    existing[key_id] = spki_b64
    pub_registry_path.write_text(
        json.dumps(existing, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    return KeyGenerationResult(
        key_id=key_id,
        private_key_path=priv_path.as_posix(),
        trusted_keys_path=pub_registry_path.as_posix(),
        public_key_spki_b64=spki_b64,
    )


def load_trusted_keys_file(trusted_keys_path: str | Path) -> dict[str, str]:
    """Loads a JSON mapping of key_id -> Base64 DER SPKI public key."""
    path = Path(trusted_keys_path)
    if not path.is_file():
        raise FileNotFoundError(f"Trusted keys registry not found: {path}")
    parsed = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Trusted keys file must contain a JSON object.")
    return {str(k): str(v) for k, v in parsed.items()}


def build_and_sign_scope(
    *,
    scope_id: str,
    owner_identity: str,
    authorized_project: str,
    trust_zone: TrustZone,
    allowed_targets: Sequence[str],
    excluded_targets: Sequence[str],
    allowed_operations: Sequence[OperationCategory],
    approved_by: str,
    approval_reference: str,
    max_approved_tier: int,
    approval_token: Optional[str],
    key_id: str,
    private_key_path: str | Path,
    valid_days: int = 30,
    max_requests_per_minute: int = 60,
    allow_network_egress: bool = False,
    require_isolated_container: bool = False,
    now_utc: Optional[datetime] = None,
) -> dict[str, Any]:
    """Builds a canonical CRS-Forge scope object and signs it with ECDSA P-256 + SHA-256."""
    if len(scope_id.strip()) < 16:
        raise ValueError("scope_id must be at least 16 characters (e.g., 'scope-proj-20261206').")
    if not allowed_targets:
        raise ValueError("allowed_targets must contain at least one path or target.")
    if not allowed_operations:
        raise ValueError("allowed_operations must contain at least one OperationCategory.")
    if max_approved_tier < 0 or max_approved_tier > 3:
        raise ValueError("max_approved_tier must be between 0 and 3.")

    ref_time = now_utc or datetime.now(timezone.utc)
    valid_from = (ref_time - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    valid_until = (ref_time + timedelta(days=valid_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    approved_at = ref_time.strftime("%Y-%m-%dT%H:%M:%SZ")

    token_sha256 = (
        hashlib.sha256(approval_token.encode("utf-8")).hexdigest()
        if approval_token
        else "0" * 64
    )

    normalized_allowed = [Path(t).as_posix() if (":" in t or "/" in t or "\\" in t) else t for t in allowed_targets]
    normalized_excluded = [Path(t).as_posix() if (":" in t or "/" in t or "\\" in t) else t for t in excluded_targets]

    unsigned_scope: dict[str, Any] = {
        "schema_version": "1.0.0",
        "scope_id": scope_id,
        "owner_identity": owner_identity,
        "authorized_project": authorized_project,
        "trust_zone": trust_zone.value,
        "allowed_targets": normalized_allowed,
        "excluded_targets": normalized_excluded,
        "allowed_operations": [op.value for op in allowed_operations],
        "valid_from_utc": valid_from,
        "valid_until_utc": valid_until,
        "human_approval": {
            "approved_by": approved_by,
            "approval_reference": approval_reference,
            "approved_at_utc": approved_at,
            "max_approved_tier": max_approved_tier,
            "approval_token_sha256": token_sha256,
        },
        "constraints": {
            "max_requests_per_minute": max_requests_per_minute,
            "allow_network_egress": allow_network_egress,
            "require_isolated_container": require_isolated_container,
        },
    }

    priv_pem = Path(private_key_path).read_bytes()
    loaded_key = serialization.load_pem_private_key(priv_pem, password=None)
    if not isinstance(loaded_key, ec.EllipticCurvePrivateKey):
        raise ValueError("Private key must be an ECDSA P-256 key.")

    canonical_bytes = json.dumps(
        unsigned_scope,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    der_sig = loaded_key.sign(canonical_bytes, ec.ECDSA(hashes.SHA256()))

    signed_scope = dict(unsigned_scope)
    signed_scope["signature"] = {
        "algorithm": "ECDSA_P256_SHA256",
        "key_id": key_id,
        "signature_base64": base64.b64encode(der_sig).decode("ascii"),
    }
    return signed_scope


def verify_signed_scope_dict(
    scope_dict: Mapping[str, Any],
    trusted_public_keys: Mapping[str, str],
) -> tuple[bool, str]:
    """Verifies a signed scope dictionary offline against trusted SPKI Base64 public keys."""
    sig_block = scope_dict.get("signature")
    if not isinstance(sig_block, Mapping):
        return False, "Missing signature block."

    if sig_block.get("algorithm") != "ECDSA_P256_SHA256":
        return False, f"Unsupported signature algorithm: {sig_block.get('algorithm')}"

    key_id = str(sig_block.get("key_id", ""))
    pub_b64 = trusted_public_keys.get(key_id)
    if not pub_b64:
        return False, f"Untrusted or unknown key_id: '{key_id}'"

    sig_b64 = str(sig_block.get("signature_base64", ""))
    if not sig_b64:
        return False, "Empty signature_base64."

    unsigned_copy = {k: v for k, v in scope_dict.items() if k != "signature"}
    canonical_bytes = json.dumps(
        unsigned_copy,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    try:
        spki_der = base64.b64decode(pub_b64)
        pub_key = serialization.load_der_public_key(spki_der)
        if not isinstance(pub_key, ec.EllipticCurvePublicKey):
            return False, "Trusted key is not an EC public key."
        der_sig = base64.b64decode(sig_b64)
        pub_key.verify(der_sig, canonical_bytes, ec.ECDSA(hashes.SHA256()))
        return True, f"Valid ECDSA_P256_SHA256 signature verified for key_id='{key_id}'."
    except (InvalidSignature, ValueError, TypeError) as exc:
        return False, f"Signature verification failed: {exc}"
