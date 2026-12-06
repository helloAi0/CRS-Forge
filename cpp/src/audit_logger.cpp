#include "crs_guard/audit_logger.hpp"
#include "crs_guard/crypto_verifier.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <string>
#include <utility>

namespace crs_guard {
namespace {

using json = nlohmann::json;

constexpr const char* kGenesisHash =
    "0000000000000000000000000000000000000000000000000000000000000000";

json serialize_without_entry_hash(const AuditEvent& event) {
    return json{
        {"schema_version", "1.0.0"},
        {"sequence_number", event.sequence_number},
        {"audit_event_id", event.audit_event_id},
        {"timestamp_utc", event.timestamp_utc},
        {"actor_id", event.actor_id},
        {"trust_zone", to_string(event.trust_zone)},
        {"requested_operation", to_string(event.requested_operation)},
        {"target_id", event.target_id},
        {"scope_id", event.scope_id},
        {"authorization_decision", to_string(event.authorization_decision)},
        {"policy_rule_responsible", event.policy_rule_responsible},
        {"approval_status", event.approval_status},
        {"execution_result", event.execution_result},
        {"error_details", event.error_details},
        {"correlation_id", event.correlation_id},
        {"previous_entry_hash", event.previous_entry_hash}
    };
}

}  // namespace

FileAuditLogger::FileAuditLogger(std::filesystem::path log_file_path)
    : log_file_path_(std::move(log_file_path)),
      last_entry_hash_(kGenesisHash) {
    if (!initialize_from_existing_log()) {
        initialization_failed_ = true;
    }
}

std::string FileAuditLogger::compute_entry_hash(const AuditEvent& event) {
    WindowsCngCryptoVerifier hasher;
    const json canonical = serialize_without_entry_hash(event);
    return hasher.compute_sha256_hex(canonical.dump());
}

bool FileAuditLogger::initialize_from_existing_log() {
    if (log_file_path_.empty()) {
        return false;
    }

    std::error_code ec;
    if (!std::filesystem::exists(log_file_path_, ec)) {
        if (ec) {
            return false;
        }
        next_sequence_ = 1;
        last_entry_hash_ = kGenesisHash;
        initialized_ = true;
        return true;
    }

    if (!std::filesystem::is_regular_file(log_file_path_, ec) || ec) {
        return false;
    }

    std::string detail;
    if (!verify_chain_integrity(detail)) {
        return false;
    }

    // Count existing entries and recover exact tip hash
    std::ifstream in(log_file_path_, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }

    std::uint64_t count = 0;
    std::string latest_hash = kGenesisHash;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            continue;
        }
        json j = json::parse(line, nullptr, false);
        if (j.is_discarded() || !j.is_object() || !j.contains("entry_hash") || !j["entry_hash"].is_string()) {
            return false;
        }
        ++count;
        latest_hash = j["entry_hash"].get<std::string>();
    }

    next_sequence_ = count + 1;
    last_entry_hash_ = std::move(latest_hash);
    initialized_ = true;
    return true;
}

bool FileAuditLogger::append_event(AuditEvent& event) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || initialization_failed_ || log_file_path_.empty()) {
        return false;
    }

    std::error_code ec;
    const auto parent = log_file_path_.parent_path();
    if (!parent.empty() && !std::filesystem::exists(parent, ec)) {
        std::filesystem::create_directories(parent, ec);
        if (ec) {
            return false;
        }
    }

    event.sequence_number = next_sequence_;
    if (event.audit_event_id.empty()) {
        event.audit_event_id = "audit-" + std::to_string(event.sequence_number) + "-" + event.correlation_id;
    }
    event.previous_entry_hash = last_entry_hash_;
    event.entry_hash = compute_entry_hash(event);
    if (event.entry_hash.size() != 64) {
        return false;
    }

    json full_record = serialize_without_entry_hash(event);
    full_record["entry_hash"] = event.entry_hash;

    std::ofstream out(log_file_path_, std::ios::binary | std::ios::app);
    if (!out.is_open()) {
        return false;
    }

    const std::string line = full_record.dump() + "\n";
    out.write(line.data(), static_cast<std::streamsize>(line.size()));
    out.flush();
    if (!out.good()) {
        return false;
    }

    last_entry_hash_ = event.entry_hash;
    ++next_sequence_;
    return true;
}

bool FileAuditLogger::verify_chain_integrity(std::string& error_detail_out) const {
    if (log_file_path_.empty()) {
        error_detail_out = "Audit log file path is empty.";
        return false;
    }

    std::error_code ec;
    if (!std::filesystem::exists(log_file_path_, ec)) {
        if (ec) {
            error_detail_out = "Filesystem error checking audit log path.";
            return false;
        }
        error_detail_out.clear();
        return true;
    }

    std::ifstream in(log_file_path_, std::ios::binary);
    if (!in.is_open()) {
        error_detail_out = "Unable to open audit log file for integrity verification.";
        return false;
    }

    WindowsCngCryptoVerifier hasher;
    std::uint64_t expected_seq = 1;
    std::string expected_prev_hash = kGenesisHash;
    std::string line;

    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            continue;
        }

        json j = json::parse(line, nullptr, false);
        if (j.is_discarded() || !j.is_object()) {
            error_detail_out = "Corrupted JSON at audit sequence #" + std::to_string(expected_seq) + ".";
            return false;
        }

        if (!j.contains("sequence_number") || !j["sequence_number"].is_number_unsigned() ||
            !j.contains("previous_entry_hash") || !j["previous_entry_hash"].is_string() ||
            !j.contains("entry_hash") || !j["entry_hash"].is_string()) {
            error_detail_out = "Missing integrity fields at audit sequence #" + std::to_string(expected_seq) + ".";
            return false;
        }

        const std::uint64_t seq = j["sequence_number"].get<std::uint64_t>();
        if (seq != expected_seq) {
            error_detail_out = "Sequence discontinuity at record #" + std::to_string(expected_seq) +
                               " (found #" + std::to_string(seq) + ").";
            return false;
        }

        const std::string prev_hash = j["previous_entry_hash"].get<std::string>();
        if (prev_hash != expected_prev_hash) {
            error_detail_out = "Broken hash chain link at sequence #" + std::to_string(expected_seq) + ".";
            return false;
        }

        const std::string recorded_hash = j["entry_hash"].get<std::string>();
        json without_hash = j;
        without_hash.erase("entry_hash");
        const std::string recomputed_hash = hasher.compute_sha256_hex(without_hash.dump());

        if (recomputed_hash.empty() || recomputed_hash != recorded_hash) {
            error_detail_out = "Tampered audit entry detected at sequence #" + std::to_string(expected_seq) + ".";
            return false;
        }

        expected_prev_hash = recorded_hash;
        ++expected_seq;
    }

    error_detail_out.clear();
    return true;
}

}  // namespace crs_guard