#include "crs_guard/audit_logger.hpp"
#include "crs_guard/crypto_verifier.hpp"
#include "crs_guard/guard_engine.hpp"
#include "crs_guard/guard_types.hpp"

#include <filesystem>
#include <iostream>
#include <memory>
#include <string>

int main(int argc, char* argv[]) {
    if (argc < 5) {
        std::cerr << "Usage: crs_guard_cli <scope_json_path> <audit_log_path> <project_id> <target_path>\n";
        return 2;
    }

    const std::filesystem::path scope_path = argv[1];
    const std::filesystem::path audit_path = argv[2];
    const std::string project_id = argv[3];
    const std::string target_path = argv[4];

    crs_guard::GuardConfig config;
    auto crypto = std::make_unique<crs_guard::WindowsCngCryptoVerifier>();
    auto audit = std::make_unique<crs_guard::FileAuditLogger>(audit_path);

    crs_guard::GuardEngine engine(std::move(config), std::move(crypto), std::move(audit));

    crs_guard::ActionRequest request;
    request.correlation_id = "cli-verify-0001";
    request.agent_id = "cli-operator-check";
    request.operator_id = "local-operator";
    request.requested_zone = crs_guard::TrustZone::Zone0_DefensiveDev;
    request.project_id = project_id;
    request.operation = crs_guard::OperationCategory::StaticAnalysis;
    request.target = target_path;
    request.tool_name = "static_reader";
    request.nonce = "cli-nonce-0001";

    const crs_guard::GuardDecision decision = engine.authorize_from_scope_file(scope_path, request);

    std::cout << "Decision       : " << crs_guard::to_string(decision.decision) << "\n"
              << "Deny Reason    : " << crs_guard::to_string(decision.deny_reason) << "\n"
              << "Policy Rule    : " << decision.policy_rule_id << "\n"
              << "Required Tier  : " << crs_guard::to_string(decision.required_approval_tier) << "\n"
              << "Scope ID       : " << decision.scope_id << "\n"
              << "Audit Event ID : " << decision.audit_event_id << "\n"
              << "Audit Hash     : " << decision.audit_entry_hash << "\n"
              << "Explanation    : " << decision.explanation << "\n";

    return decision.is_allowed() ? 0 : 1;
}