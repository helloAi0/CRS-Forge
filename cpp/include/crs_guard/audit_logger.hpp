#pragma once

#include "crs_guard/guard_types.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>

namespace crs_guard {

// Section 6.4: Complete tamper-evident audit event record
struct AuditEvent {
    std::uint64_t sequence_number = 0;
    std::string audit_event_id;
    std::string timestamp_utc;
    std::string actor_id;
    TrustZone trust_zone = TrustZone::Unknown;
    OperationCategory requested_operation = OperationCategory::Unknown;
    std::string target_id;
    std::string scope_id;
    Decision authorization_decision = Decision::Deny;
    std::string policy_rule_responsible;
    std::string approval_status;
    std::string execution_result;
    std::string error_details;
    std::string correlation_id;
    std::string previous_entry_hash;
    std::string entry_hash;
};

class IAuditLogger {
public:
    virtual ~IAuditLogger() = default;

    // Appends an event and populates sequence_number, previous_entry_hash, and entry_hash.
    // Returns false if persistence or hashing fails (forcing GuardEngine to fail closed).
    [[nodiscard]] virtual bool append_event(AuditEvent& event) = 0;

    // Verifies the entire hash chain from genesis to the latest entry on disk.
    [[nodiscard]] virtual bool verify_chain_integrity(std::string& error_detail_out) const = 0;
};

// Append-only JSONL audit writer with SHA-256 hash chaining
class FileAuditLogger final : public IAuditLogger {
public:
    explicit FileAuditLogger(std::filesystem::path log_file_path);
    ~FileAuditLogger() override = default;

    FileAuditLogger(const FileAuditLogger&) = delete;
    FileAuditLogger& operator=(const FileAuditLogger&) = delete;

    [[nodiscard]] bool append_event(AuditEvent& event) override;
    [[nodiscard]] bool verify_chain_integrity(std::string& error_detail_out) const override;

private:
    std::filesystem::path log_file_path_;
    mutable std::mutex mutex_;
    std::uint64_t next_sequence_ = 1;
    std::string last_entry_hash_;
    bool initialized_ = false;
    bool initialization_failed_ = false;

    bool initialize_from_existing_log();
    [[nodiscard]] static std::string compute_entry_hash(const AuditEvent& event);
};

}  // namespace crs_guard