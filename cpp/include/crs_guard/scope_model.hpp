#pragma once

#include "crs_guard/guard_types.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace crs_guard {

struct HumanApprovalMetadata {
    std::string approved_by;
    std::string approval_reference;
    std::string approved_at_utc;
    ApprovalTier max_approved_tier = ApprovalTier::Tier0_ReadOnly;
    std::string approval_token_sha256;
};

struct ScopeConstraints {
    std::uint32_t max_requests_per_minute = 1;
    bool allow_network_egress = false;
    bool require_isolated_container = true;
};

struct ScopeSignature {
    std::string algorithm;
    std::string key_id;
    std::string signature_base64;
};

struct ScopeDocument {
    std::string schema_version;
    std::string scope_id;
    std::string owner_identity;
    std::string authorized_project;
    TrustZone trust_zone = TrustZone::Unknown;
    std::vector<std::string> normalized_allowed_targets;
    std::vector<std::string> normalized_excluded_targets;
    std::vector<OperationCategory> allowed_operations;
    std::string valid_from_utc;
    std::string valid_until_utc;
    std::int64_t valid_from_epoch = 0;
    std::int64_t valid_until_epoch = 0;
    HumanApprovalMetadata human_approval;
    ScopeConstraints constraints;
    ScopeSignature signature;

    // Canonical JSON string of all fields except "signature", used for ECDSA verification
    std::string canonical_signed_payload;
};

struct ActionRequest {
    std::string correlation_id;
    std::string agent_id;
    std::string operator_id;
    std::string nonce;
    std::string project_id;
    TrustZone requested_zone = TrustZone::Unknown;
    OperationCategory operation = OperationCategory::Unknown;
    std::string tool_name;
    std::string target;
    std::string tool_arguments_canonical;
    std::string approval_token;
    std::string request_timestamp_utc;
};

struct GuardDecision {
    Decision decision = Decision::Deny;
    DenyReason deny_reason = DenyReason::InternalGuardError;
    std::string policy_rule_id = "RULE-00-FAIL-CLOSED-DEFAULT";
    TrustZone effective_zone = TrustZone::Unknown;
    ApprovalTier required_approval_tier = ApprovalTier::Tier4_Prohibited;
    std::string scope_id;
    std::string explanation;
    std::string audit_event_id;
    std::string audit_entry_hash;

    [[nodiscard]] bool is_allowed() const noexcept {
        return decision == Decision::Allow;
    }
};

}  // namespace crs_guard