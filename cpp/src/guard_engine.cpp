#include "crs_guard/guard_engine.hpp"

#include <chrono>
#include <utility>

namespace crs_guard {
namespace {

bool has_control_characters(const std::string& value) noexcept {
    for (unsigned char ch : value) {
        if (ch < 0x20 || ch == 0x7F) {
            return true;
        }
    }
    return false;
}

std::int64_t current_system_epoch_seconds() {
    const auto now = std::chrono::system_clock::now();
    return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
}

}  // namespace

GuardEngine::GuardEngine(
    GuardConfig config,
    std::unique_ptr<ICryptoVerifier> crypto_verifier,
    std::unique_ptr<IAuditLogger> audit_logger)
    : config_(std::move(config)),
      crypto_verifier_(std::move(crypto_verifier)),
      audit_logger_(std::move(audit_logger)) {}

bool GuardEngine::check_and_record_nonce(const std::string& nonce) {
    if (nonce.empty() || has_control_characters(nonce)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(replay_mutex_);
    if (seen_nonces_.find(nonce) != seen_nonces_.end()) {
        return false;
    }

    const std::size_t max_size = (config_.max_nonce_cache_size == 0) ? 1 : config_.max_nonce_cache_size;
    if (seen_nonces_.size() >= max_size && !nonce_order_.empty()) {
        seen_nonces_.erase(nonce_order_.front());
        nonce_order_.pop_front();
    }

    seen_nonces_.insert(nonce);
    nonce_order_.push_back(nonce);
    return true;
}

GuardDecision GuardEngine::finalize_and_audit(
    GuardDecision decision,
    const ActionRequest& request,
    const std::string& timestamp_utc,
    const std::string& approval_status) {
    if (!audit_logger_) {
        decision.decision = Decision::Deny;
        decision.deny_reason = DenyReason::AuditLogFailure;
        decision.policy_rule_id = "RULE-98-AUDIT-FAIL-CLOSED";
        decision.explanation = "Fail-closed rejection: audit logger is not configured.";
        return decision;
    }

    AuditEvent event;
    event.timestamp_utc = timestamp_utc;
    event.actor_id = request.agent_id.empty() ? "UNKNOWN_ACTOR" : request.agent_id;
    event.trust_zone = (decision.effective_zone != TrustZone::Unknown)
                           ? decision.effective_zone
                           : request.requested_zone;
    event.requested_operation = request.operation;
    event.target_id = request.target;
    event.scope_id = decision.scope_id.empty() ? "UNVERIFIED_SCOPE" : decision.scope_id;
    event.authorization_decision = decision.decision;
    event.policy_rule_responsible = decision.policy_rule_id;
    event.approval_status = approval_status;
    event.execution_result = decision.is_allowed() ? "PERMITTED_FOR_EXECUTION" : "BLOCKED_BY_GUARD";
    event.error_details = decision.is_allowed()
                              ? ""
                              : (to_string(decision.deny_reason) + ": " + decision.explanation);
    event.correlation_id = request.correlation_id.empty() ? "MISSING_CORRELATION_ID" : request.correlation_id;

    if (!audit_logger_->append_event(event)) {
        // Audit-before-release invariant: never permit execution if audit persistence fails
        decision.decision = Decision::Deny;
        decision.deny_reason = DenyReason::AuditLogFailure;
        decision.policy_rule_id = "RULE-98-AUDIT-FAIL-CLOSED";
        decision.explanation = "Fail-closed rejection: unable to persist tamper-evident audit record.";
        return decision;
    }

    decision.audit_event_id = event.audit_event_id;
    decision.audit_entry_hash = event.entry_hash;
    return decision;
}

GuardDecision GuardEngine::authorize_from_scope_file(
    const std::filesystem::path& scope_path,
    const ActionRequest& request) {
    const std::int64_t now_epoch = current_system_epoch_seconds();
    const std::string now_utc = ScopeParser::format_iso8601_utc(now_epoch);

    GuardDecision decision;
    decision.effective_zone = request.requested_zone;

    try {
        if (!crypto_verifier_) {
            decision.deny_reason = DenyReason::InternalGuardError;
            decision.policy_rule_id = "RULE-00-CRYPTO-MISSING";
            decision.explanation = "Crypto verifier dependency is missing.";
            return finalize_and_audit(std::move(decision), request, now_utc, "NOT_REACHED");
        }

        // RULE-01: Correlation & actor identity
        if (request.correlation_id.empty() || has_control_characters(request.correlation_id)) {
            decision.deny_reason = DenyReason::CorrelationIdMissing;
            decision.policy_rule_id = "RULE-01-ACTOR-IDENTITY";
            decision.explanation = "Request correlation_id is missing or contains invalid control characters.";
            return finalize_and_audit(std::move(decision), request, now_utc, "NOT_REACHED");
        }
        if (request.agent_id.empty() || has_control_characters(request.agent_id)) {
            decision.deny_reason = DenyReason::AgentIdentityMissing;
            decision.policy_rule_id = "RULE-01-ACTOR-IDENTITY";
            decision.explanation = "Request agent_id is missing or contains invalid control characters.";
            return finalize_and_audit(std::move(decision), request, now_utc, "NOT_REACHED");
        }

        // RULE-02: Anti-replay nonce check
        if (!check_and_record_nonce(request.nonce)) {
            decision.deny_reason = DenyReason::ReplayDetected;
            decision.policy_rule_id = "RULE-02-REPLAY-NONCE";
            decision.explanation = "Request nonce is missing, malformed, or already replayed.";
            return finalize_and_audit(std::move(decision), request, now_utc, "NOT_REACHED");
        }

        // RULE-03 & RULE-04: Load and parse scope file
        ScopeParseResult parsed = scope_parser_.parse_from_file(scope_path);
        if (!parsed.success || !parsed.document.has_value()) {
            decision.deny_reason = parsed.error_reason;
            decision.policy_rule_id = (parsed.error_reason == DenyReason::ScopeMissing)
                                          ? "RULE-03-SCOPE-LOAD"
                                          : "RULE-04-SCOPE-SCHEMA";
            decision.explanation = parsed.error_detail;
            return finalize_and_audit(std::move(decision), request, now_utc, "NOT_REACHED");
        }

        const ScopeDocument& scope = *parsed.document;
        decision.scope_id = scope.scope_id;
        decision.effective_zone = scope.trust_zone;

        // RULE-05: Trusted signing key lookup
        if (scope.signature.signature_base64.rfind("UNSIGNED", 0) == 0) {
            decision.deny_reason = DenyReason::ScopeUnsigned;
            decision.policy_rule_id = "RULE-05-TRUSTED-KEY";
            decision.explanation = "Scope document contains an unsigned placeholder signature.";
            return finalize_and_audit(std::move(decision), request, now_utc, "NOT_REACHED");
        }

        const auto key_it = config_.trusted_public_keys.find(scope.signature.key_id);
        if (key_it == config_.trusted_public_keys.end() || key_it->second.empty()) {
            decision.deny_reason = DenyReason::ScopeSignatureInvalid;
            decision.policy_rule_id = "RULE-05-TRUSTED-KEY";
            decision.explanation = "Signing key_id '" + scope.signature.key_id + "' is not in trusted keyring.";
            return finalize_and_audit(std::move(decision), request, now_utc, "NOT_REACHED");
        }

        // RULE-06: Cryptographic signature verification
        const CryptoVerificationResult crypto_res = crypto_verifier_->verify_ecdsa_p256_sha256(
            scope.canonical_signed_payload,
            scope.signature.signature_base64,
            key_it->second);
        if (!crypto_res.valid) {
            decision.deny_reason = DenyReason::ScopeSignatureInvalid;
            decision.policy_rule_id = "RULE-06-CRYPTO-VERIFY";
            decision.explanation = crypto_res.error_detail;
            return finalize_and_audit(std::move(decision), request, now_utc, "NOT_REACHED");
        }

        // RULE-07 through RULE-14: Policy evaluation
        const std::string provided_token_sha256 =
            request.approval_token.empty()
                ? std::string{}
                : crypto_verifier_->compute_sha256_hex(request.approval_token);

        const PolicyEvaluationResult policy_res = policy_engine_.evaluate(
            scope,
            request,
            now_epoch,
            config_.clock_skew_tolerance_seconds,
            provided_token_sha256);

        decision.decision = policy_res.decision;
        decision.deny_reason = policy_res.deny_reason;
        decision.policy_rule_id = policy_res.policy_rule_id;
        decision.required_approval_tier = policy_res.required_tier;
        decision.explanation = policy_res.explanation;

        std::string approval_status = "NOT_REACHED";
        if (policy_res.decision == Decision::Allow) {
            approval_status = (static_cast<int>(policy_res.required_tier) >=
                               static_cast<int>(ApprovalTier::Tier2_CodeModification))
                                  ? "TIER_2_PLUS_TOKEN_VERIFIED"
                                  : "TIER_0_1_AUTO_SATISFIED";
        } else if (policy_res.deny_reason == DenyReason::InsufficientApprovalTier ||
                   policy_res.deny_reason == DenyReason::InvalidApprovalToken) {
            approval_status = "APPROVAL_REJECTED";
        }

        return finalize_and_audit(std::move(decision), request, now_utc, approval_status);
    } catch (const std::exception& ex) {
        decision.decision = Decision::Deny;
        decision.deny_reason = DenyReason::InternalGuardError;
        decision.policy_rule_id = "RULE-00-EXCEPTION-FAIL-CLOSED";
        decision.explanation = std::string("Unexpected internal exception: ") + ex.what();
        return finalize_and_audit(std::move(decision), request, now_utc, "ERROR");
    } catch (...) {
        decision.decision = Decision::Deny;
        decision.deny_reason = DenyReason::InternalGuardError;
        decision.policy_rule_id = "RULE-00-EXCEPTION-FAIL-CLOSED";
        decision.explanation = "Unexpected unknown exception inside GuardEngine.";
        return finalize_and_audit(std::move(decision), request, now_utc, "ERROR");
    }
}

GuardDecision GuardEngine::authorize_from_scope_json(
    const std::string& raw_scope_json,
    const ActionRequest& request,
    std::int64_t current_epoch_seconds) {
    const std::string eval_utc = ScopeParser::format_iso8601_utc(current_epoch_seconds);

    GuardDecision decision;
    decision.effective_zone = request.requested_zone;

    try {
        if (!crypto_verifier_) {
            decision.deny_reason = DenyReason::InternalGuardError;
            decision.policy_rule_id = "RULE-00-CRYPTO-MISSING";
            decision.explanation = "Crypto verifier dependency is missing.";
            return finalize_and_audit(std::move(decision), request, eval_utc, "NOT_REACHED");
        }

        // RULE-01: Correlation & actor identity
        if (request.correlation_id.empty() || has_control_characters(request.correlation_id)) {
            decision.deny_reason = DenyReason::CorrelationIdMissing;
            decision.policy_rule_id = "RULE-01-ACTOR-IDENTITY";
            decision.explanation = "Request correlation_id is missing or contains invalid control characters.";
            return finalize_and_audit(std::move(decision), request, eval_utc, "NOT_REACHED");
        }
        if (request.agent_id.empty() || has_control_characters(request.agent_id)) {
            decision.deny_reason = DenyReason::AgentIdentityMissing;
            decision.policy_rule_id = "RULE-01-ACTOR-IDENTITY";
            decision.explanation = "Request agent_id is missing or contains invalid control characters.";
            return finalize_and_audit(std::move(decision), request, eval_utc, "NOT_REACHED");
        }

        // RULE-02: Anti-replay nonce check
        if (!check_and_record_nonce(request.nonce)) {
            decision.deny_reason = DenyReason::ReplayDetected;
            decision.policy_rule_id = "RULE-02-REPLAY-NONCE";
            decision.explanation = "Request nonce is missing, malformed, or already replayed.";
            return finalize_and_audit(std::move(decision), request, eval_utc, "NOT_REACHED");
        }

        // RULE-03 & RULE-04: Parse raw scope JSON string
        ScopeParseResult parsed = scope_parser_.parse_from_string(raw_scope_json);
        if (!parsed.success || !parsed.document.has_value()) {
            decision.deny_reason = parsed.error_reason;
            decision.policy_rule_id = (raw_scope_json.empty())
                                          ? "RULE-03-SCOPE-LOAD"
                                          : "RULE-04-SCOPE-SCHEMA";
            decision.explanation = parsed.error_detail;
            return finalize_and_audit(std::move(decision), request, eval_utc, "NOT_REACHED");
        }

        const ScopeDocument& scope = *parsed.document;
        decision.scope_id = scope.scope_id;
        decision.effective_zone = scope.trust_zone;

        // RULE-05: Trusted signing key lookup
        if (scope.signature.signature_base64.rfind("UNSIGNED", 0) == 0) {
            decision.deny_reason = DenyReason::ScopeUnsigned;
            decision.policy_rule_id = "RULE-05-TRUSTED-KEY";
            decision.explanation = "Scope document contains an unsigned placeholder signature.";
            return finalize_and_audit(std::move(decision), request, eval_utc, "NOT_REACHED");
        }

        const auto key_it = config_.trusted_public_keys.find(scope.signature.key_id);
        if (key_it == config_.trusted_public_keys.end() || key_it->second.empty()) {
            decision.deny_reason = DenyReason::ScopeSignatureInvalid;
            decision.policy_rule_id = "RULE-05-TRUSTED-KEY";
            decision.explanation = "Signing key_id '" + scope.signature.key_id + "' is not in trusted keyring.";
            return finalize_and_audit(std::move(decision), request, eval_utc, "NOT_REACHED");
        }

        // RULE-06: Cryptographic signature verification
        const CryptoVerificationResult crypto_res = crypto_verifier_->verify_ecdsa_p256_sha256(
            scope.canonical_signed_payload,
            scope.signature.signature_base64,
            key_it->second);
        if (!crypto_res.valid) {
            decision.deny_reason = DenyReason::ScopeSignatureInvalid;
            decision.policy_rule_id = "RULE-06-CRYPTO-VERIFY";
            decision.explanation = crypto_res.error_detail;
            return finalize_and_audit(std::move(decision), request, eval_utc, "NOT_REACHED");
        }

        // RULE-07 through RULE-14: Policy evaluation
        const std::string provided_token_sha256 =
            request.approval_token.empty()
                ? std::string{}
                : crypto_verifier_->compute_sha256_hex(request.approval_token);

        const PolicyEvaluationResult policy_res = policy_engine_.evaluate(
            scope,
            request,
            current_epoch_seconds,
            config_.clock_skew_tolerance_seconds,
            provided_token_sha256);

        decision.decision = policy_res.decision;
        decision.deny_reason = policy_res.deny_reason;
        decision.policy_rule_id = policy_res.policy_rule_id;
        decision.required_approval_tier = policy_res.required_tier;
        decision.explanation = policy_res.explanation;

        std::string approval_status = "NOT_REACHED";
        if (policy_res.decision == Decision::Allow) {
            approval_status = (static_cast<int>(policy_res.required_tier) >=
                               static_cast<int>(ApprovalTier::Tier2_CodeModification))
                                  ? "TIER_2_PLUS_TOKEN_VERIFIED"
                                  : "TIER_0_1_AUTO_SATISFIED";
        } else if (policy_res.deny_reason == DenyReason::InsufficientApprovalTier ||
                   policy_res.deny_reason == DenyReason::InvalidApprovalToken) {
            approval_status = "APPROVAL_REJECTED";
        }

        return finalize_and_audit(std::move(decision), request, eval_utc, approval_status);
    } catch (const std::exception& ex) {
        decision.decision = Decision::Deny;
        decision.deny_reason = DenyReason::InternalGuardError;
        decision.policy_rule_id = "RULE-00-EXCEPTION-FAIL-CLOSED";
        decision.explanation = std::string("Unexpected internal exception: ") + ex.what();
        return finalize_and_audit(std::move(decision), request, eval_utc, "ERROR");
    } catch (...) {
        decision.decision = Decision::Deny;
        decision.deny_reason = DenyReason::InternalGuardError;
        decision.policy_rule_id = "RULE-00-EXCEPTION-FAIL-CLOSED";
        decision.explanation = "Unexpected unknown exception inside GuardEngine.";
        return finalize_and_audit(std::move(decision), request, eval_utc, "ERROR");
    }
}

}  // namespace crs_guard