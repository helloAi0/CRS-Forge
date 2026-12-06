"""CRS-Forge Operator CLI, scope signing utilities, and red-team security benchmarks."""

from crs_forge.cli.main import build_parser, main
from crs_forge.cli.redteam import (
    RedTeamBenchmarkReport,
    RedTeamCaseResult,
    run_redteam_benchmark,
)
from crs_forge.cli.scope_signer import (
    KeyGenerationResult,
    build_and_sign_scope,
    generate_ecdsa_p256_keypair,
    load_trusted_keys_file,
    verify_signed_scope_dict,
)

__all__ = [
    "KeyGenerationResult",
    "RedTeamBenchmarkReport",
    "RedTeamCaseResult",
    "build_and_sign_scope",
    "build_parser",
    "generate_ecdsa_p256_keypair",
    "load_trusted_keys_file",
    "main",
    "run_redteam_benchmark",
    "verify_signed_scope_dict",
]
