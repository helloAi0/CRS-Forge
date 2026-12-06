#pragma once

#include "crs_guard/guard_types.hpp"
#include "crs_guard/scope_model.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

namespace crs_guard {

struct ScopeParseResult {
    bool success = false;
    std::optional<ScopeDocument> document;
    DenyReason error_reason = DenyReason::ScopeMalformed;
    std::string error_detail;
};

class ScopeParser {
public:
    ScopeParser() = default;
    ~ScopeParser() = default;

    // Reads and parses an untrusted scope.json file from disk
    [[nodiscard]] ScopeParseResult parse_from_file(const std::filesystem::path& scope_path) const;

    // Parses an untrusted JSON string into a validated ScopeDocument
    [[nodiscard]] ScopeParseResult parse_from_string(const std::string& raw_json) const;

    // Normalizes target paths/identifiers and detects path traversal or Unicode anomalies
    [[nodiscard]] static bool normalize_and_validate_target(
        const std::string& raw_target,
        std::string& normalized_out,
        DenyReason& error_out,
        std::string& detail_out);

    // Parses strict ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SSZ") into Unix epoch seconds
    [[nodiscard]] static bool parse_iso8601_utc(
        const std::string& timestamp_utc,
        std::int64_t& epoch_seconds_out);

    // Formats Unix epoch seconds into strict ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SSZ")
    [[nodiscard]] static std::string format_iso8601_utc(std::int64_t epoch_seconds);
};

}  // namespace crs_guard