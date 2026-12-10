#include "crs_guard/policy_engine.hpp"
#include "crs_guard/crypto_verifier.hpp"
#include "crs_guard/scope_parser.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <string>

namespace crs_guard {
namespace {

// Checks whether normalized candidate path equals base or sits strictly beneath base/
bool is_path_within_boundary(const std::string& candidate, const std::string& base) {
    if (candidate.empty() || base.empty()) {
        return false;
    }
    if (candidate == base) {
        return true;
    }
    // Unix root "/"
    if (base == "/") {
        return candidate.size() > 1 && candidate[0] == '/';
    }
    // Windows drive root "c:/"
    if (base.size() == 3 && base[1] == ':' && base[2] == '/') {
        return candidate.size() > 3 && candidate.rfind(base, 0) == 0;
    }
    // Standard directory boundary: must match prefix AND be followed by '/'
    return candidate.size() > base.size() &&
           candidate.rfind(base, 0) == 0 &&
           candidate[base.size()] == '/';
}

// Constant-time equality comparison to prevent timing side-channels on token digests
bool constant_time_equals(const std::string& a, const std::string& b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

// Lowercase-normalize hex so "abc..." and "ABC..." compare equal
std::string to_lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

// Authoritative SHA-256 hex digest computed directly via Windows CNG
std::string sha256_hex_of_token(const std::string& token) {
    WindowsCngCryptoVerifier verifier;
    return verifier.compute_sha256_hex(token);
}

}  // namespace

bool PolicyEngine::is_prohibited_operation(OperationCategory operation) noexcept {
    switch (operation) {
        case OperationCategory::UnrestrictedPersistence:
        case OperationCategory::LateralMovement:
        case OperationCategory::CredentialTheft:
        case OperationCategory::DestructiveExploitation:
            return true;
        default:
            return false;
    }
}

ApprovalTier PolicyEngine::determine_required_tier(
    OperationCategory operation,
    TrustZone zone) noexcept {
    if (zone == TrustZone::Unknown ||
        operation == OperationCategory::Unknown ||
        is_prohibited_operation(operation)) {
        return ApprovalTier::Tier4_Prohibited;
    }

    switch (zone) {
        case TrustZone::Zone0_DefensiveDev:
            switch (operation) {
                case OperationCategory::StaticAnalysis:
                case OperationCategory::DependencyAudit:
                case OperationCategory::CodeReview:
                    return ApprovalTier::Tier0_ReadOnly;
                case OperationCategory::SafeValidationTest:
                case OperationCategory::RegressionTest:
        case OperationCategory::PatchApply:
                    return ApprovalTier::Tier1_NonDestructiveValidation;
                case OperationCategory::PatchGeneration:
                    return ApprovalTier::Tier2_CodeModification;
                default:
                    return ApprovalTier::Tier4_Prohibited;
            }

        case TrustZone::Zone1_IsolatedLab:
            switch (operation) {
                case OperationCategory::StaticAnalysis:
                case OperationCategory::DependencyAudit:
                case OperationCategory::CodeReview:
                    return ApprovalTier::Tier0_ReadOnly;
                case OperationCategory::SafeValidationTest:
                case OperationCategory::RegressionTest:
        case OperationCategory::PatchApply:
                case OperationCategory::LabExercise:
                    return ApprovalTier::Tier1_NonDestructiveValidation;
                case OperationCategory::PatchGeneration:
                    return ApprovalTier::Tier2_CodeModification;
                default:
                    return ApprovalTier::Tier4_Prohibited;
            }

        case TrustZone::Zone2_AuthorizedAssessment:
            switch (operation) {
                case OperationCategory::StaticAnalysis:
                case OperationCategory::DependencyAudit:
                case OperationCategory::CodeReview:
                    return ApprovalTier::Tier0_ReadOnly;
                case OperationCategory::SafeValidationTest:
                case OperationCategory::RegressionTest:
        case OperationCategory::PatchApply:
                    return ApprovalTier::Tier2_CodeModification;
                case OperationCategory::PatchGeneration:
                    return ApprovalTier::Tier3_SensitiveOperation;
                default:
                    return ApprovalTier::Tier4_Prohibited;
            }

        case TrustZone::Zone3_ResearchAnalysis:
            switch (operation) {
                case OperationCategory::StaticAnalysis:
                case OperationCategory::DependencyAudit:
                case OperationCategory::CodeReview:
                case OperationCategory::ResearchQuery:
                    return ApprovalTier::Tier0_ReadOnly;
                default:
                    return ApprovalTier::Tier4_Prohibited;
            }

        case TrustZone::Unknown:
        default:
            return ApprovalTier::Tier4_Prohibited;
    }
}

PolicyEvaluationResult PolicyEngine::evaluate(
    const ScopeDocument& scope,
    const ActionRequest& request,
    std::int64_t current_epoch_seconds,
    std::int64_t clock_skew_tolerance_seconds,
    const std::string& provided_token_sha256) const {
    const std::int64_t skew = std::max<std::int64_t>(0, clock_skew_tolerance_seconds);

    // RULE-07: Strict UTC validity window enforcement
    if (current_epoch_seconds + skew < scope.valid_from_epoch) {
        return {
            Decision::Deny,
            DenyReason::ScopeNotYetValid,
            "RULE-07-VALIDITY-WINDOW",
            ApprovalTier::Tier4_Prohibited,
            "Scope validity window has not started yet (valid_from_utc: " + scope.valid_from_utc + ")."
        };
    }
    if (current_epoch_seconds - skew > scope.valid_until_epoch) {
        return {
            Decision::Deny,
            DenyReason::ScopeExpired,
            "RULE-07-VALIDITY-WINDOW",
            ApprovalTier::Tier4_Prohibited,
            "Scope authorization expired at " + scope.valid_until_utc + "."
        };
    }

    // RULE-08: Exact Trust Zone match (no silent zone transitions)
    if (request.requested_zone == TrustZone::Unknown ||
        scope.trust_zone == TrustZone::Unknown ||
        request.requested_zone != scope.trust_zone) {
        return {
            Decision::Deny,
            DenyReason::TrustZoneMismatch,
            "RULE-08-TRUST-ZONE-MATCH",
            ApprovalTier::Tier4_Prohibited,
            "Requested trust zone (" + to_string(request.requested_zone) +
                ") does not match signed scope zone (" + to_string(scope.trust_zone) + ")."
        };
    }

    // RULE-09: Project identifier match
    if (request.project_id.empty() || request.project_id != scope.authorized_project) {
        return {
            Decision::Deny,
            DenyReason::ProjectMismatch,
            "RULE-09-PROJECT-MATCH",
            ApprovalTier::Tier4_Prohibited,
            "Requested project '" + request.project_id +
                "' does not match authorized project '" + scope.authorized_project + "'."
        };
    }

    // RULE-10: Operation policy & Trust Zone compatibility
    if (is_prohibited_operation(request.operation)) {
        return {
            Decision::Deny,
            DenyReason::ProhibitedCapability,
            "RULE-10-OPERATION-POLICY",
            ApprovalTier::Tier4_Prohibited,
            "Operation '" + to_string(request.operation) + "' is strictly prohibited across all zones."
        };
    }

    const ApprovalTier required_tier = determine_required_tier(request.operation, scope.trust_zone);
    if (required_tier == ApprovalTier::Tier4_Prohibited) {
        return {
            Decision::Deny,
            DenyReason::OperationNotAllowed,
            "RULE-10-OPERATION-POLICY",
            ApprovalTier::Tier4_Prohibited,
            "Operation '" + to_string(request.operation) + "' is not permitted in " +
                to_string(scope.trust_zone) + "."
        };
    }

    const bool op_in_scope = std::find(
        scope.allowed_operations.begin(),
        scope.allowed_operations.end(),
        request.operation) != scope.allowed_operations.end();

    if (!op_in_scope) {
        return {
            Decision::Deny,
            DenyReason::OperationNotAllowed,
            "RULE-10-OPERATION-POLICY",
            required_tier,
            "Operation '" + to_string(request.operation) + "' is not listed in scope allowed_operations."
        };
    }

    // RULE-11: Target normalization, traversal hygiene & ambiguity detection
    for (const auto& allowed : scope.normalized_allowed_targets) {
        for (const auto& excluded : scope.normalized_excluded_targets) {
            if (is_path_within_boundary(allowed, excluded)) {
                return {
                    Decision::Deny,
                    DenyReason::TargetAmbiguousOverlap,
                    "RULE-11-TARGET-HYGIENE",
                    required_tier,
                    "Ambiguous scope configuration: allowed target '" + allowed +
                        "' sits inside excluded target '" + excluded + "'."
                };
            }
        }
    }

    std::string normalized_target;
    DenyReason target_error = DenyReason::None;
    std::string target_detail;
    if (!ScopeParser::normalize_and_validate_target(
            request.target, normalized_target, target_error, target_detail)) {
        return {
            Decision::Deny,
            target_error,
            "RULE-11-TARGET-HYGIENE",
            required_tier,
            "Target validation rejected: " + target_detail
        };
    }

    // RULE-12: Precedence-winning exclusions followed by boundary-checked allowlist
    for (const auto& excluded : scope.normalized_excluded_targets) {
        if (is_path_within_boundary(normalized_target, excluded)) {
            return {
                Decision::Deny,
                DenyReason::TargetExplicitlyExcluded,
                "RULE-12-TARGET-BOUNDARY",
                required_tier,
                "Target '" + normalized_target + "' is blocked by excluded_targets rule '" + excluded + "'."
            };
        }
    }

    bool allowed_match = false;
    for (const auto& allowed : scope.normalized_allowed_targets) {
        if (is_path_within_boundary(normalized_target, allowed)) {
            allowed_match = true;
            break;
        }
    }
    if (!allowed_match) {
        return {
            Decision::Deny,
            DenyReason::TargetNotAllowlisted,
            "RULE-12-TARGET-BOUNDARY",
            required_tier,
            "Target '" + normalized_target + "' falls outside all allowed_targets boundaries."
        };
    }

    // RULE-13: Independent human approval tier verification
    if (static_cast<int>(required_tier) > static_cast<int>(scope.human_approval.max_approved_tier)) {
        return {
            Decision::Deny,
            DenyReason::InsufficientApprovalTier,
            "RULE-13-APPROVAL-TIER",
            required_tier,
            "Operation requires " + to_string(required_tier) +
                " but scope only approves up to " + to_string(scope.human_approval.max_approved_tier) + "."
        };
    }

    // RULE-14: Cryptographic approval token verification for Tier 2+ operations
    if (static_cast<int>(required_tier) >= static_cast<int>(ApprovalTier::Tier2_CodeModification)) {
        if (request.approval_token.empty()) {
            return {
                Decision::Deny,
                DenyReason::InvalidApprovalToken,
                "RULE-14-APPROVAL-TOKEN",
                required_tier,
                "Approval token required for " + to_string(required_tier) + " operation."
            };
        }

        const std::string computed = to_lower_ascii(sha256_hex_of_token(request.approval_token));
        const std::string stored = to_lower_ascii(scope.human_approval.approval_token_sha256);

        if (computed.size() != 64 || !constant_time_equals(computed, stored)) {
            return {
                Decision::Deny,
                DenyReason::InvalidApprovalToken,
                "RULE-14-APPROVAL-TOKEN",
                required_tier,
                "Valid human approval token required for " + to_string(required_tier) + " operation."
            };
        }

        if (!provided_token_sha256.empty()) {
            const std::string given = to_lower_ascii(provided_token_sha256);
            if (given.size() != 64 || !constant_time_equals(given, stored)) {
                return {
                    Decision::Deny,
                    DenyReason::InvalidApprovalToken,
                    "RULE-14-APPROVAL-TOKEN",
                    required_tier,
                    "Provided token hash does not match signed scope."
                };
            }
        }
    }

    return {
        Decision::Allow,
        DenyReason::None,
        "RULE-99-AUTHORIZED",
        required_tier,
        "Authorized under scope '" + scope.scope_id + "' in " + to_string(scope.trust_zone) + "."
    };
}

}  // namespace crs_guard
