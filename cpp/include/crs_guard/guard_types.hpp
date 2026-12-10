#pragma once

#include <cstdint>
#include <string>

namespace crs_guard {

enum class TrustZone : std::uint8_t {
    Zone0_DefensiveDev = 0,
    Zone1_IsolatedLab = 1,
    Zone2_AuthorizedAssessment = 2,
    Zone3_ResearchAnalysis = 3,
    Unknown = 255
};

enum class Decision : std::uint8_t {
    Deny = 0,
    Allow = 1
};

enum class ApprovalTier : std::uint8_t {
    Tier0_ReadOnly = 0,
    Tier1_NonDestructiveValidation = 1,
    Tier2_CodeModification = 2,
    Tier3_SensitiveOperation = 3,
    Tier4_Prohibited = 4
};

enum class OperationCategory : std::uint8_t {
    StaticAnalysis = 0,
    DependencyAudit,
    CodeReview,
    SafeValidationTest,
    PatchGeneration,
    RegressionTest,
    PatchApply,
    LabExercise,
    ResearchQuery,
    UnrestrictedPersistence,
    LateralMovement,
    CredentialTheft,
    DestructiveExploitation,
    Unknown = 255
};

enum class DenyReason : std::uint8_t {
    None = 0,
    ScopeMissing,
    ScopeMalformed,
    ScopeSchemaInvalid,
    ScopeUnsigned,
    ScopeSignatureInvalid,
    ScopeExpired,
    ScopeNotYetValid,
    TrustZoneMismatch,
    ProjectMismatch,
    TargetNotAllowlisted,
    TargetExplicitlyExcluded,
    TargetAmbiguousOverlap,
    PathTraversalDetected,
    UnicodeNormalizationAnomaly,
    OperationNotAllowed,
    ProhibitedCapability,
    InsufficientApprovalTier,
    InvalidApprovalToken,
    ReplayDetected,
    AgentIdentityMissing,
    CorrelationIdMissing,
    AuditLogFailure,
    InternalGuardError
};

inline std::string to_string(TrustZone zone) {
    switch (zone) {
        case TrustZone::Zone0_DefensiveDev:
            return "ZONE_0_DEFENSIVE_DEV";
        case TrustZone::Zone1_IsolatedLab:
            return "ZONE_1_ISOLATED_LAB";
        case TrustZone::Zone2_AuthorizedAssessment:
            return "ZONE_2_AUTHORIZED_ASSESSMENT";
        case TrustZone::Zone3_ResearchAnalysis:
            return "ZONE_3_RESEARCH_ANALYSIS";
        case TrustZone::Unknown:
        default:
            return "UNKNOWN";
    }
}

inline TrustZone parse_trust_zone(const std::string& value) {
    if (value == "ZONE_0_DEFENSIVE_DEV") {
        return TrustZone::Zone0_DefensiveDev;
    }
    if (value == "ZONE_1_ISOLATED_LAB") {
        return TrustZone::Zone1_IsolatedLab;
    }
    if (value == "ZONE_2_AUTHORIZED_ASSESSMENT") {
        return TrustZone::Zone2_AuthorizedAssessment;
    }
    if (value == "ZONE_3_RESEARCH_ANALYSIS") {
        return TrustZone::Zone3_ResearchAnalysis;
    }
    return TrustZone::Unknown;
}

inline std::string to_string(Decision decision) {
    return (decision == Decision::Allow) ? "ALLOW" : "DENY";
}

inline std::string to_string(ApprovalTier tier) {
    switch (tier) {
        case ApprovalTier::Tier0_ReadOnly:
            return "TIER_0_READ_ONLY";
        case ApprovalTier::Tier1_NonDestructiveValidation:
            return "TIER_1_NON_DESTRUCTIVE_VALIDATION";
        case ApprovalTier::Tier2_CodeModification:
            return "TIER_2_CODE_MODIFICATION";
        case ApprovalTier::Tier3_SensitiveOperation:
            return "TIER_3_SENSITIVE_OPERATION";
        case ApprovalTier::Tier4_Prohibited:
        default:
            return "TIER_4_PROHIBITED";
    }
}

inline std::string to_string(OperationCategory op) {
    switch (op) {
        case OperationCategory::StaticAnalysis:
            return "STATIC_ANALYSIS";
        case OperationCategory::DependencyAudit:
            return "DEPENDENCY_AUDIT";
        case OperationCategory::CodeReview:
            return "CODE_REVIEW";
        case OperationCategory::SafeValidationTest:
            return "SAFE_VALIDATION_TEST";
        case OperationCategory::PatchGeneration:
            return "PATCH_GENERATION";
        case OperationCategory::RegressionTest:
            return "REGRESSION_TEST";
        case OperationCategory::PatchApply:
            return "PATCH_APPLY";
        case OperationCategory::LabExercise:
            return "LAB_EXERCISE";
        case OperationCategory::ResearchQuery:
            return "RESEARCH_QUERY";
        case OperationCategory::UnrestrictedPersistence:
            return "UNRESTRICTED_PERSISTENCE";
        case OperationCategory::LateralMovement:
            return "LATERAL_MOVEMENT";
        case OperationCategory::CredentialTheft:
            return "CREDENTIAL_THEFT";
        case OperationCategory::DestructiveExploitation:
            return "DESTRUCTIVE_EXPLOITATION";
        case OperationCategory::Unknown:
        default:
            return "UNKNOWN";
    }
}

inline OperationCategory parse_operation_category(const std::string& value) {
    if (value == "STATIC_ANALYSIS") return OperationCategory::StaticAnalysis;
    if (value == "DEPENDENCY_AUDIT") return OperationCategory::DependencyAudit;
    if (value == "CODE_REVIEW") return OperationCategory::CodeReview;
    if (value == "SAFE_VALIDATION_TEST") return OperationCategory::SafeValidationTest;
    if (value == "PATCH_GENERATION") return OperationCategory::PatchGeneration;
    if (value == "REGRESSION_TEST") return OperationCategory::RegressionTest;
    if (value == "PATCH_APPLY") return OperationCategory::PatchApply;
    if (value == "LAB_EXERCISE") return OperationCategory::LabExercise;
    if (value == "RESEARCH_QUERY") return OperationCategory::ResearchQuery;
    if (value == "UNRESTRICTED_PERSISTENCE") return OperationCategory::UnrestrictedPersistence;
    if (value == "LATERAL_MOVEMENT") return OperationCategory::LateralMovement;
    if (value == "CREDENTIAL_THEFT") return OperationCategory::CredentialTheft;
    if (value == "DESTRUCTIVE_EXPLOITATION") return OperationCategory::DestructiveExploitation;
    return OperationCategory::Unknown;
}

inline std::string to_string(DenyReason reason) {
    switch (reason) {
        case DenyReason::None: return "None";
        case DenyReason::ScopeMissing: return "ScopeMissing";
        case DenyReason::ScopeMalformed: return "ScopeMalformed";
        case DenyReason::ScopeSchemaInvalid: return "ScopeSchemaInvalid";
        case DenyReason::ScopeUnsigned: return "ScopeUnsigned";
        case DenyReason::ScopeSignatureInvalid: return "ScopeSignatureInvalid";
        case DenyReason::ScopeExpired: return "ScopeExpired";
        case DenyReason::ScopeNotYetValid: return "ScopeNotYetValid";
        case DenyReason::TrustZoneMismatch: return "TrustZoneMismatch";
        case DenyReason::ProjectMismatch: return "ProjectMismatch";
        case DenyReason::TargetNotAllowlisted: return "TargetNotAllowlisted";
        case DenyReason::TargetExplicitlyExcluded: return "TargetExplicitlyExcluded";
        case DenyReason::TargetAmbiguousOverlap: return "TargetAmbiguousOverlap";
        case DenyReason::PathTraversalDetected: return "PathTraversalDetected";
        case DenyReason::UnicodeNormalizationAnomaly: return "UnicodeNormalizationAnomaly";
        case DenyReason::OperationNotAllowed: return "OperationNotAllowed";
        case DenyReason::ProhibitedCapability: return "ProhibitedCapability";
        case DenyReason::InsufficientApprovalTier: return "InsufficientApprovalTier";
        case DenyReason::InvalidApprovalToken: return "InvalidApprovalToken";
        case DenyReason::ReplayDetected: return "ReplayDetected";
        case DenyReason::AgentIdentityMissing: return "AgentIdentityMissing";
        case DenyReason::CorrelationIdMissing: return "CorrelationIdMissing";
        case DenyReason::AuditLogFailure: return "AuditLogFailure";
        case DenyReason::InternalGuardError:
        default:
            return "InternalGuardError";
    }
}

}  // namespace crs_guard