#pragma once

#include "crs_guard/guard_types.hpp"
#include "crs_guard/scope_model.hpp"

#include <cstdint>
#include <string>

namespace crs_guard {

struct PolicyEvaluationResult {
    Decision decision = Decision::Deny;
    DenyReason deny_reason = DenyReason::InternalGuardError;
    std::string policy_rule_id = "RULE-00-FAIL-CLOSED-DEFAULT";
    ApprovalTier required_tier = ApprovalTier::Tier4_Prohibited;
    std::string explanation;
};

// Deterministic Policy Decision Point (PDP)
class PolicyEngine {
public:
    PolicyEngine() = default;
    ~PolicyEngine() = default;

    // Evaluates a verified ScopeDocument against an ActionRequest at current_epoch_seconds
    [[nodiscard]] PolicyEvaluationResult evaluate(
        const ScopeDocument& scope,
        const ActionRequest& request,
        std::int64_t current_epoch_seconds,
        std::int64_t clock_skew_tolerance_seconds,
        const std::string& provided_token_sha256) const;

    // Independently computes the mandatory approval tier (agents cannot override this)
    [[nodiscard]] static ApprovalTier determine_required_tier(
        OperationCategory operation,
        TrustZone zone) noexcept;

    // Returns true for capabilities prohibited across all zones (Section 5)
    [[nodiscard]] static bool is_prohibited_operation(OperationCategory operation) noexcept;
};

}  // namespace crs_guard