#pragma once

#include "crs_guard/audit_logger.hpp"
#include "crs_guard/crypto_verifier.hpp"
#include "crs_guard/guard_types.hpp"
#include "crs_guard/policy_engine.hpp"
#include "crs_guard/scope_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace crs_guard {

struct GuardConfig {
    // Map of key_id -> Base64-encoded SubjectPublicKeyInfo (SPKI) ECDSA P-256 public key
    std::unordered_map<std::string, std::string> trusted_public_keys;
    std::int64_t clock_skew_tolerance_seconds = 30;
    std::size_t max_nonce_cache_size = 10000;
};

// Top-level Policy Enforcement & Decision Orchestrator
class GuardEngine {
public:
    GuardEngine(
        GuardConfig config,
        std::unique_ptr<ICryptoVerifier> crypto_verifier,
        std::unique_ptr<IAuditLogger> audit_logger);

    ~GuardEngine() = default;

    GuardEngine(const GuardEngine&) = delete;
    GuardEngine& operator=(const GuardEngine&) = delete;

    // Evaluates a request against a scope.json file on disk (uses system UTC clock)
    [[nodiscard]] GuardDecision authorize_from_scope_file(
        const std::filesystem::path& scope_path,
        const ActionRequest& request);

    // Evaluates a request against raw scope JSON with an explicit evaluation timestamp
    [[nodiscard]] GuardDecision authorize_from_scope_json(
        const std::string& raw_scope_json,
        const ActionRequest& request,
        std::int64_t current_epoch_seconds);

private:
    GuardConfig config_;
    std::unique_ptr<ICryptoVerifier> crypto_verifier_;
    std::unique_ptr<IAuditLogger> audit_logger_;
    ScopeParser scope_parser_;
    PolicyEngine policy_engine_;

    mutable std::mutex replay_mutex_;
    std::unordered_set<std::string> seen_nonces_;
    std::deque<std::string> nonce_order_;

    [[nodiscard]] bool check_and_record_nonce(const std::string& nonce);
    [[nodiscard]] GuardDecision finalize_and_audit(
        GuardDecision decision,
        const ActionRequest& request,
        const std::string& timestamp_utc,
        const std::string& approval_status);
};

}  // namespace crs_guard