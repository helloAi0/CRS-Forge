#include "crs_guard/guard_ffi.h"

#include "crs_guard/audit_logger.hpp"
#include "crs_guard/crypto_verifier.hpp"
#include "crs_guard/guard_engine.hpp"
#include "crs_guard/guard_types.hpp"

#include <nlohmann/json.hpp>

#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <new>
#include <string>

struct CrsGuardHandle {
    std::filesystem::path audit_log_path;
    std::mutex api_mutex;
    std::unique_ptr<crs_guard::GuardEngine> engine;
};

namespace {

using json = nlohmann::json;

char* allocate_c_string(const std::string& str) noexcept {
    char* buffer = new (std::nothrow) char[str.size() + 1];
    if (buffer == nullptr) {
        return nullptr;
    }
    std::memcpy(buffer, str.data(), str.size());
    buffer[str.size()] = '\0';
    return buffer;
}

std::string serialize_decision(const crs_guard::GuardDecision& decision) {
    const json payload = {
        {"decision", crs_guard::to_string(decision.decision)},
        {"is_allowed", decision.is_allowed()},
        {"deny_reason", crs_guard::to_string(decision.deny_reason)},
        {"policy_rule_id", decision.policy_rule_id},
        {"required_approval_tier", crs_guard::to_string(decision.required_approval_tier)},
        {"effective_zone", crs_guard::to_string(decision.effective_zone)},
        {"scope_id", decision.scope_id},
        {"audit_event_id", decision.audit_event_id},
        {"audit_entry_hash", decision.audit_entry_hash},
        {"explanation", decision.explanation}
    };
    return payload.dump();
}

char* make_fail_closed_decision_cstr(
    crs_guard::DenyReason reason,
    const std::string& rule_id,
    const std::string& explanation) noexcept {
    try {
        crs_guard::GuardDecision denied;
        denied.decision = crs_guard::Decision::Deny;
        denied.deny_reason = reason;
        denied.policy_rule_id = rule_id;
        denied.explanation = explanation;
        return allocate_c_string(serialize_decision(denied));
    } catch (...) {
        return nullptr;
    }
}

bool parse_action_request_json(
    const char* request_json,
    crs_guard::ActionRequest& request_out,
    std::string& error_out) {
    if (request_json == nullptr || request_json[0] == '\0') {
        error_out = "FFI request_json pointer is null or empty.";
        return false;
    }

    const json j = json::parse(request_json, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        error_out = "FFI request_json is not a valid JSON object.";
        return false;
    }

    auto read_optional_string = [&](const char* key, std::string& target) -> bool {
        if (!j.contains(key) || j[key].is_null()) {
            return true;
        }
        if (!j[key].is_string()) {
            error_out = std::string("Field '") + key + "' must be a string.";
            return false;
        }
        target = j[key].get<std::string>();
        return true;
    };

    std::string zone_str;
    std::string op_str;

    if (!read_optional_string("correlation_id", request_out.correlation_id) ||
        !read_optional_string("agent_id", request_out.agent_id) ||
        !read_optional_string("operator_id", request_out.operator_id) ||
        !read_optional_string("requested_zone", zone_str) ||
        !read_optional_string("project_id", request_out.project_id) ||
        !read_optional_string("operation", op_str) ||
        !read_optional_string("target", request_out.target) ||
        !read_optional_string("tool_name", request_out.tool_name) ||
        !read_optional_string("tool_arguments_canonical", request_out.tool_arguments_canonical) ||
        !read_optional_string("approval_token", request_out.approval_token) ||
        !read_optional_string("nonce", request_out.nonce) ||
        !read_optional_string("request_timestamp_utc", request_out.request_timestamp_utc)) {
        return false;
    }

    if (!zone_str.empty()) {
        request_out.requested_zone = crs_guard::parse_trust_zone(zone_str);
    }
    if (!op_str.empty()) {
        request_out.operation = crs_guard::parse_operation_category(op_str);
    }

    return true;
}

}  // namespace

extern "C" {

CRS_GUARD_API CrsGuardHandle* crs_guard_create(const char* config_json) {
    try {
        if (config_json == nullptr || config_json[0] == '\0') {
            return nullptr;
        }

        const json cfg = json::parse(config_json, nullptr, false);
        if (cfg.is_discarded() || !cfg.is_object()) {
            return nullptr;
        }

        if (!cfg.contains("audit_log_path") || !cfg["audit_log_path"].is_string()) {
            return nullptr;
        }
        const std::string log_path_str = cfg["audit_log_path"].get<std::string>();
        if (log_path_str.empty()) {
            return nullptr;
        }

        crs_guard::GuardConfig guard_cfg;

        if (cfg.contains("trusted_public_keys") && !cfg["trusted_public_keys"].is_null()) {
            if (!cfg["trusted_public_keys"].is_object()) {
                return nullptr;
            }
            for (const auto& [key_id, pub_val] : cfg["trusted_public_keys"].items()) {
                if (!pub_val.is_string()) {
                    return nullptr;
                }
                guard_cfg.trusted_public_keys[key_id] = pub_val.get<std::string>();
            }
        }

        if (cfg.contains("clock_skew_tolerance_seconds") && !cfg["clock_skew_tolerance_seconds"].is_null()) {
            if (!cfg["clock_skew_tolerance_seconds"].is_number_integer()) {
                return nullptr;
            }
            guard_cfg.clock_skew_tolerance_seconds = cfg["clock_skew_tolerance_seconds"].get<std::int64_t>();
        }

        if (cfg.contains("max_nonce_cache_size") && !cfg["max_nonce_cache_size"].is_null()) {
            if (!cfg["max_nonce_cache_size"].is_number_unsigned()) {
                return nullptr;
            }
            guard_cfg.max_nonce_cache_size = cfg["max_nonce_cache_size"].get<std::size_t>();
        }

        const std::filesystem::path audit_path(log_path_str);
        auto logger = std::make_unique<crs_guard::FileAuditLogger>(audit_path);
        std::string chain_err;
        if (!logger->verify_chain_integrity(chain_err)) {
            return nullptr;
        }

        auto handle = std::make_unique<CrsGuardHandle>();
        handle->audit_log_path = audit_path;
        handle->engine = std::make_unique<crs_guard::GuardEngine>(
            std::move(guard_cfg),
            std::make_unique<crs_guard::WindowsCngCryptoVerifier>(),
            std::move(logger));

        return handle.release();
    } catch (...) {
        return nullptr;
    }
}

CRS_GUARD_API char* crs_guard_authorize_file(
    CrsGuardHandle* handle,
    const char* scope_file_path,
    const char* request_json) {
    try {
        if (handle == nullptr || handle->engine == nullptr) {
            return make_fail_closed_decision_cstr(
                crs_guard::DenyReason::InternalGuardError,
                "RULE-00-FFI-NULL-HANDLE",
                "Fail-closed rejection: GuardEngine handle is null.");
        }
        if (scope_file_path == nullptr) {
            return make_fail_closed_decision_cstr(
                crs_guard::DenyReason::ScopeMissing,
                "RULE-03-SCOPE-LOAD",
                "Fail-closed rejection: scope_file_path pointer is null.");
        }

        crs_guard::ActionRequest request;
        std::string parse_err;
        if (!parse_action_request_json(request_json, request, parse_err)) {
            return make_fail_closed_decision_cstr(
                crs_guard::DenyReason::InternalGuardError,
                "RULE-00-FFI-MALFORMED-REQUEST",
                parse_err);
        }

        std::lock_guard<std::mutex> lock(handle->api_mutex);
        const crs_guard::GuardDecision decision =
            handle->engine->authorize_from_scope_file(std::filesystem::path(scope_file_path), request);
        return allocate_c_string(serialize_decision(decision));
    } catch (const std::exception& ex) {
        return make_fail_closed_decision_cstr(
            crs_guard::DenyReason::InternalGuardError,
            "RULE-00-FFI-EXCEPTION",
            std::string("Fail-closed FFI exception: ") + ex.what());
    } catch (...) {
        return make_fail_closed_decision_cstr(
            crs_guard::DenyReason::InternalGuardError,
            "RULE-00-FFI-EXCEPTION",
            "Fail-closed unknown FFI exception.");
    }
}

CRS_GUARD_API char* crs_guard_authorize_json(
    CrsGuardHandle* handle,
    const char* raw_scope_json,
    const char* request_json,
    int64_t current_epoch_seconds) {
    try {
        if (handle == nullptr || handle->engine == nullptr) {
            return make_fail_closed_decision_cstr(
                crs_guard::DenyReason::InternalGuardError,
                "RULE-00-FFI-NULL-HANDLE",
                "Fail-closed rejection: GuardEngine handle is null.");
        }

        const std::string scope_str = (raw_scope_json != nullptr) ? std::string(raw_scope_json) : std::string{};

        crs_guard::ActionRequest request;
        std::string parse_err;
        if (!parse_action_request_json(request_json, request, parse_err)) {
            return make_fail_closed_decision_cstr(
                crs_guard::DenyReason::InternalGuardError,
                "RULE-00-FFI-MALFORMED-REQUEST",
                parse_err);
        }

        std::lock_guard<std::mutex> lock(handle->api_mutex);
        const crs_guard::GuardDecision decision =
            handle->engine->authorize_from_scope_json(scope_str, request, current_epoch_seconds);
        return allocate_c_string(serialize_decision(decision));
    } catch (const std::exception& ex) {
        return make_fail_closed_decision_cstr(
            crs_guard::DenyReason::InternalGuardError,
            "RULE-00-FFI-EXCEPTION",
            std::string("Fail-closed FFI exception: ") + ex.what());
    } catch (...) {
        return make_fail_closed_decision_cstr(
            crs_guard::DenyReason::InternalGuardError,
            "RULE-00-FFI-EXCEPTION",
            "Fail-closed unknown FFI exception.");
    }
}

CRS_GUARD_API char* crs_guard_verify_audit_chain(CrsGuardHandle* handle) {
    try {
        if (handle == nullptr) {
            const json err_json = {{"valid", false}, {"error_detail", "GuardEngine handle is null."}};
            return allocate_c_string(err_json.dump());
        }

        std::lock_guard<std::mutex> lock(handle->api_mutex);
        crs_guard::FileAuditLogger verifier(handle->audit_log_path);
        std::string detail;
        const bool ok = verifier.verify_chain_integrity(detail);
        const json res_json = {{"valid", ok}, {"error_detail", detail}};
        return allocate_c_string(res_json.dump());
    } catch (const std::exception& ex) {
        const json err_json = {{"valid", false}, {"error_detail", ex.what()}};
        return allocate_c_string(err_json.dump());
    } catch (...) {
        const json err_json = {{"valid", false}, {"error_detail", "Unknown exception verifying audit chain."}};
        return allocate_c_string(err_json.dump());
    }
}

CRS_GUARD_API void crs_guard_free_string(char* str) {
    delete[] str;
}

CRS_GUARD_API void crs_guard_destroy(CrsGuardHandle* handle) {
    delete handle;
}

}  // extern "C"
