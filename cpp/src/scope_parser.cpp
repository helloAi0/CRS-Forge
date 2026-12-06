#include "crs_guard/scope_parser.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <regex>
#include <sstream>
#include <unordered_set>

namespace crs_guard {
namespace {

using json = nlohmann::json;

bool has_exact_keys(const json& obj, const std::unordered_set<std::string>& expected_keys) {
    if (!obj.is_object() || obj.size() != expected_keys.size()) {
        return false;
    }
    for (const auto& [key, _] : obj.items()) {
        if (expected_keys.find(key) == expected_keys.end()) {
            return false;
        }
    }
    return true;
}

bool is_lowercase_hex_64(const std::string& value) {
    if (value.size() != 64) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}

bool is_leap_year(int year) noexcept {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

int days_in_month(int year, int month) noexcept {
    static constexpr int kDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month < 1 || month > 12) {
        return 0;
    }
    if (month == 2 && is_leap_year(year)) {
        return 29;
    }
    return kDays[month - 1];
}

// Portable civil date to Unix days since 1970-01-01 (Howard Hinnant algorithm)
std::int64_t days_from_civil(int y, unsigned m, unsigned d) noexcept {
    y -= m <= 2;
    const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

void civil_from_days(std::int64_t z, int& y_out, unsigned& m_out, unsigned& d_out) noexcept {
    z += 719468;
    const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const std::int64_t y = static_cast<std::int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    d_out = doy - (153 * mp + 2) / 5 + 1;
    m_out = mp < 10 ? mp + 3 : mp - 9;
    y_out = static_cast<int>(y + (m_out <= 2));
}

bool contains_encoded_traversal(const std::string& input) {
    std::string lower;
    lower.reserve(input.size());
    for (unsigned char ch : input) {
        lower.push_back(static_cast<char>(std::tolower(ch)));
    }
    return lower.find("%2e") != std::string::npos ||
           lower.find("%2f") != std::string::npos ||
           lower.find("%5c") != std::string::npos;
}

}  // namespace

ScopeParseResult ScopeParser::parse_from_file(const std::filesystem::path& scope_path) const {
    if (scope_path.empty()) {
        return {false, std::nullopt, DenyReason::ScopeMissing, "Scope file path is empty."};
    }

    std::error_code ec;
    if (!std::filesystem::exists(scope_path, ec) || ec ||
        !std::filesystem::is_regular_file(scope_path, ec) || ec) {
        return {false, std::nullopt, DenyReason::ScopeMissing,
                "Scope file does not exist or is not a regular file: " + scope_path.string()};
    }

    std::ifstream file(scope_path, std::ios::binary);
    if (!file.is_open()) {
        return {false, std::nullopt, DenyReason::ScopeMissing,
                "Unable to open scope file: " + scope_path.string()};
    }

    std::ostringstream buffer;
    buffer << file.rdbuf();
    if (file.bad()) {
        return {false, std::nullopt, DenyReason::ScopeMalformed,
                "I/O error while reading scope file."};
    }

    return parse_from_string(buffer.str());
}

ScopeParseResult ScopeParser::parse_from_string(const std::string& raw_json) const {
    if (raw_json.empty()) {
        return {false, std::nullopt, DenyReason::ScopeMalformed, "Scope JSON content is empty."};
    }

    // Strip optional UTF-8 BOM written by Windows PowerShell UTF8 encoders
    std::string clean_json = raw_json;
    if (clean_json.size() >= 3 &&
        static_cast<unsigned char>(clean_json[0]) == 0xEF &&
        static_cast<unsigned char>(clean_json[1]) == 0xBB &&
        static_cast<unsigned char>(clean_json[2]) == 0xBF) {
        clean_json.erase(0, 3);
    }

    json j = json::parse(clean_json, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        return {false, std::nullopt, DenyReason::ScopeMalformed,
                "Scope content is not a valid JSON object."};
    }

    static const std::unordered_set<std::string> kTopLevelKeys = {
        "schema_version",
        "scope_id",
        "owner_identity",
        "authorized_project",
        "trust_zone",
        "allowed_targets",
        "excluded_targets",
        "allowed_operations",
        "valid_from_utc",
        "valid_until_utc",
        "human_approval",
        "constraints",
        "signature"
    };

    if (!has_exact_keys(j, kTopLevelKeys)) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "Scope JSON missing required fields or contains unknown fields."};
    }

    ScopeDocument doc;

    if (!j["schema_version"].is_string() || j["schema_version"].get<std::string>() != "1.0.0") {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "Unsupported or missing schema_version (expected 1.0.0)."};
    }
    doc.schema_version = "1.0.0";

    static const std::regex kScopeIdRegex("^scope-[a-zA-Z0-9_-]{8,64}$");
    if (!j["scope_id"].is_string() ||
        !std::regex_match(j["scope_id"].get<std::string>(), kScopeIdRegex)) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "Invalid scope_id format."};
    }
    doc.scope_id = j["scope_id"].get<std::string>();

    if (!j["owner_identity"].is_string()) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid, "owner_identity must be string."};
    }
    doc.owner_identity = j["owner_identity"].get<std::string>();
    if (doc.owner_identity.size() < 3 || doc.owner_identity.size() > 128) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "owner_identity length out of bounds (3..128)."};
    }

    static const std::regex kProjectRegex("^[a-zA-Z0-9._-]{2,64}$");
    if (!j["authorized_project"].is_string() ||
        !std::regex_match(j["authorized_project"].get<std::string>(), kProjectRegex)) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "Invalid authorized_project identifier."};
    }
    doc.authorized_project = j["authorized_project"].get<std::string>();

    if (!j["trust_zone"].is_string()) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid, "trust_zone must be string."};
    }
    doc.trust_zone = parse_trust_zone(j["trust_zone"].get<std::string>());
    if (doc.trust_zone == TrustZone::Unknown) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "Unknown trust_zone value."};
    }

    // Parse & normalize allowed_targets
    if (!j["allowed_targets"].is_array() || j["allowed_targets"].empty()) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "allowed_targets must be a non-empty array."};
    }
    std::unordered_set<std::string> seen_allowed;
    for (const auto& item : j["allowed_targets"]) {
        if (!item.is_string()) {
            return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                    "allowed_targets entries must be strings."};
        }
        std::string norm;
        DenyReason target_err = DenyReason::None;
        std::string target_detail;
        if (!normalize_and_validate_target(item.get<std::string>(), norm, target_err, target_detail)) {
            return {false, std::nullopt, target_err,
                    "Invalid allowed_targets entry: " + target_detail};
        }
        if (!seen_allowed.insert(norm).second) {
            return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                    "Duplicate entry in allowed_targets: " + norm};
        }
        doc.normalized_allowed_targets.push_back(std::move(norm));
    }

    // Parse & normalize excluded_targets
    if (!j["excluded_targets"].is_array()) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "excluded_targets must be an array."};
    }
    std::unordered_set<std::string> seen_excluded;
    for (const auto& item : j["excluded_targets"]) {
        if (!item.is_string()) {
            return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                    "excluded_targets entries must be strings."};
        }
        std::string norm;
        DenyReason target_err = DenyReason::None;
        std::string target_detail;
        if (!normalize_and_validate_target(item.get<std::string>(), norm, target_err, target_detail)) {
            return {false, std::nullopt, target_err,
                    "Invalid excluded_targets entry: " + target_detail};
        }
        if (!seen_excluded.insert(norm).second) {
            return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                    "Duplicate entry in excluded_targets: " + norm};
        }
        doc.normalized_excluded_targets.push_back(std::move(norm));
    }

    // Parse allowed_operations
    if (!j["allowed_operations"].is_array() || j["allowed_operations"].empty()) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "allowed_operations must be a non-empty array."};
    }
    std::unordered_set<int> seen_ops;
    for (const auto& item : j["allowed_operations"]) {
        if (!item.is_string()) {
            return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                    "allowed_operations entries must be strings."};
        }
        OperationCategory op = parse_operation_category(item.get<std::string>());
        if (op == OperationCategory::Unknown ||
            op == OperationCategory::UnrestrictedPersistence ||
            op == OperationCategory::LateralMovement ||
            op == OperationCategory::CredentialTheft ||
            op == OperationCategory::DestructiveExploitation) {
            return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                    "Disallowed or unknown operation in scope.json: " + item.get<std::string>()};
        }
        if (!seen_ops.insert(static_cast<int>(op)).second) {
            return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                    "Duplicate operation in allowed_operations."};
        }
        doc.allowed_operations.push_back(op);
    }

    // Parse valid_from_utc & valid_until_utc
    if (!j["valid_from_utc"].is_string() || !j["valid_until_utc"].is_string()) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "Timestamps must be strings."};
    }
    doc.valid_from_utc = j["valid_from_utc"].get<std::string>();
    doc.valid_until_utc = j["valid_until_utc"].get<std::string>();

    if (!parse_iso8601_utc(doc.valid_from_utc, doc.valid_from_epoch) ||
        !parse_iso8601_utc(doc.valid_until_utc, doc.valid_until_epoch)) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "Timestamps must follow strict ISO-8601 UTC format YYYY-MM-DDTHH:MM:SSZ."};
    }
    if (doc.valid_from_epoch >= doc.valid_until_epoch) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "valid_from_utc must be strictly earlier than valid_until_utc."};
    }

    // Parse human_approval
    const auto& ha = j["human_approval"];
    static const std::unordered_set<std::string> kApprovalKeys = {
        "approved_by",
        "approval_reference",
        "approved_at_utc",
        "max_approved_tier",
        "approval_token_sha256"
    };
    if (!has_exact_keys(ha, kApprovalKeys)) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "human_approval object invalid or missing required keys."};
    }
    if (!ha["approved_by"].is_string() || !ha["approval_reference"].is_string() ||
        !ha["approved_at_utc"].is_string() || !ha["max_approved_tier"].is_number_integer() ||
        !ha["approval_token_sha256"].is_string()) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "human_approval field types invalid."};
    }
    doc.human_approval.approved_by = ha["approved_by"].get<std::string>();
    doc.human_approval.approval_reference = ha["approval_reference"].get<std::string>();
    doc.human_approval.approved_at_utc = ha["approved_at_utc"].get<std::string>();
    std::int64_t approved_at_epoch = 0;
    if (doc.human_approval.approved_by.size() < 3 ||
        doc.human_approval.approval_reference.size() < 3 ||
        !parse_iso8601_utc(doc.human_approval.approved_at_utc, approved_at_epoch)) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "human_approval metadata values invalid."};
    }
    const int tier_val = ha["max_approved_tier"].get<int>();
    if (tier_val < 0 || tier_val > 3) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "max_approved_tier must be between 0 and 3."};
    }
    doc.human_approval.max_approved_tier = static_cast<ApprovalTier>(tier_val);

    doc.human_approval.approval_token_sha256 = ha["approval_token_sha256"].get<std::string>();
    if (!is_lowercase_hex_64(doc.human_approval.approval_token_sha256)) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "approval_token_sha256 must be 64 lowercase hex characters."};
    }

    // Parse constraints
    const auto& cs = j["constraints"];
    static const std::unordered_set<std::string> kConstraintKeys = {
        "max_requests_per_minute",
        "allow_network_egress",
        "require_isolated_container"
    };
    if (!has_exact_keys(cs, kConstraintKeys) ||
        !cs["max_requests_per_minute"].is_number_integer() ||
        !cs["allow_network_egress"].is_boolean() ||
        !cs["require_isolated_container"].is_boolean()) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "constraints object invalid."};
    }
    const int rpm = cs["max_requests_per_minute"].get<int>();
    if (rpm < 1 || rpm > 600) {
        return {false, std::nullopt, DenyReason::ScopeSchemaInvalid,
                "max_requests_per_minute must be in range 1..600."};
    }
    doc.constraints.max_requests_per_minute = static_cast<std::uint32_t>(rpm);
    doc.constraints.allow_network_egress = cs["allow_network_egress"].get<bool>();
    doc.constraints.require_isolated_container = cs["require_isolated_container"].get<bool>();

    // Parse signature block
    const auto& sig = j["signature"];
    static const std::unordered_set<std::string> kSignatureKeys = {
        "algorithm",
        "key_id",
        "signature_base64"
    };
    if (!has_exact_keys(sig, kSignatureKeys) ||
        !sig["algorithm"].is_string() ||
        !sig["key_id"].is_string() ||
        !sig["signature_base64"].is_string()) {
        return {false, std::nullopt, DenyReason::ScopeUnsigned,
                "signature object missing or malformed."};
    }
    doc.signature.algorithm = sig["algorithm"].get<std::string>();
    doc.signature.key_id = sig["key_id"].get<std::string>();
    doc.signature.signature_base64 = sig["signature_base64"].get<std::string>();

    if (doc.signature.algorithm != "ECDSA_P256_SHA256") {
        return {false, std::nullopt, DenyReason::ScopeSignatureInvalid,
                "Unsupported signature algorithm (expected ECDSA_P256_SHA256)."};
    }
    static const std::regex kKeyIdRegex("^[a-zA-Z0-9._-]{4,64}$");
    if (!std::regex_match(doc.signature.key_id, kKeyIdRegex)) {
        return {false, std::nullopt, DenyReason::ScopeSignatureInvalid,
                "Invalid signature key_id format."};
    }
    if (doc.signature.signature_base64.size() < 32 || doc.signature.signature_base64.size() > 512) {
        return {false, std::nullopt, DenyReason::ScopeUnsigned,
                "signature_base64 length out of valid range."};
    }

    // Build canonical signed payload (all fields except "signature", lexicographically sorted)
    json canonical_obj = j;
    canonical_obj.erase("signature");
    doc.canonical_signed_payload = canonical_obj.dump();

    return {true, std::move(doc), DenyReason::None, ""};
}

bool ScopeParser::normalize_and_validate_target(
    const std::string& raw_target,
    std::string& normalized_out,
    DenyReason& error_out,
    std::string& detail_out) {
    if (raw_target.empty() || raw_target.size() > 512) {
        error_out = DenyReason::TargetNotAllowlisted;
        detail_out = "Target must be between 1 and 512 characters.";
        return false;
    }

    // Reject control characters and non-ASCII Unicode bytes (prevents homoglyph/normalization attacks)
    for (unsigned char ch : raw_target) {
        if (ch < 0x20 || ch == 0x7F) {
            error_out = DenyReason::PathTraversalDetected;
            detail_out = "Target contains control or null characters.";
            return false;
        }
        if (ch >= 0x80) {
            error_out = DenyReason::UnicodeNormalizationAnomaly;
            detail_out = "Target contains non-ASCII Unicode bytes; ASCII canonical paths required.";
            return false;
        }
    }

    if (contains_encoded_traversal(raw_target)) {
        error_out = DenyReason::PathTraversalDetected;
        detail_out = "URL-encoded path traversal sequence detected.";
        return false;
    }

    // Replace backslashes with forward slashes and collapse consecutive slashes
    std::string unified;
    unified.reserve(raw_target.size());
    bool prev_slash = false;
    for (char ch : raw_target) {
        char mapped = (ch == '\\') ? '/' : ch;
        if (mapped == '/') {
            if (!prev_slash) {
                unified.push_back('/');
                prev_slash = true;
            }
        } else {
            unified.push_back(mapped);
            prev_slash = false;
        }
    }

    // Inspect every path segment for "." or ".." traversal
    std::size_t start = 0;
    while (start <= unified.size()) {
        std::size_t slash_pos = unified.find('/', start);
        std::string segment = (slash_pos == std::string::npos)
                                  ? unified.substr(start)
                                  : unified.substr(start, slash_pos - start);
        if (segment == ".." || segment == ".") {
            error_out = DenyReason::PathTraversalDetected;
            detail_out = "Relative dot segment ('" + segment + "') rejected in target.";
            return false;
        }
        if (slash_pos == std::string::npos) {
            break;
        }
        start = slash_pos + 1;
    }

    // Normalize Windows drive letter to lowercase (e.g., "C:/..." -> "c:/...")
    if (unified.size() >= 2 && std::isalpha(static_cast<unsigned char>(unified[0])) && unified[1] == ':') {
        unified[0] = static_cast<char>(std::tolower(static_cast<unsigned char>(unified[0])));
    }

    // Trim trailing slash unless root ("/" or "c:/")
    while (unified.size() > 1 && unified.back() == '/') {
        if (unified.size() == 3 && unified[1] == ':') {
            break;
        }
        unified.pop_back();
    }

    if (unified.empty()) {
        error_out = DenyReason::TargetNotAllowlisted;
        detail_out = "Normalized target is empty.";
        return false;
    }

    normalized_out = std::move(unified);
    error_out = DenyReason::None;
    detail_out.clear();
    return true;
}

bool ScopeParser::parse_iso8601_utc(
    const std::string& timestamp_utc,
    std::int64_t& epoch_seconds_out) {
    // Strict "YYYY-MM-DDTHH:MM:SSZ" (20 chars)
    if (timestamp_utc.size() != 20) {
        return false;
    }
    if (timestamp_utc[4] != '-' || timestamp_utc[7] != '-' ||
        timestamp_utc[10] != 'T' || timestamp_utc[13] != ':' ||
        timestamp_utc[16] != ':' || timestamp_utc[19] != 'Z') {
        return false;
    }

    auto parse_digits = [&](std::size_t pos, std::size_t len, int& out) -> bool {
        int val = 0;
        for (std::size_t i = 0; i < len; ++i) {
            unsigned char c = static_cast<unsigned char>(timestamp_utc[pos + i]);
            if (c < '0' || c > '9') {
                return false;
            }
            val = val * 10 + (c - '0');
        }
        out = val;
        return true;
    };

    int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (!parse_digits(0, 4, year) || !parse_digits(5, 2, month) ||
        !parse_digits(8, 2, day) || !parse_digits(11, 2, hour) ||
        !parse_digits(14, 2, minute) || !parse_digits(17, 2, second)) {
        return false;
    }

    if (year < 1970 || year > 2100) return false;
    if (month < 1 || month > 12) return false;
    const int max_day = days_in_month(year, month);
    if (day < 1 || day > max_day) return false;
    if (hour < 0 || hour > 23) return false;
    if (minute < 0 || minute > 59) return false;
    if (second < 0 || second > 59) return false;

    const std::int64_t days = days_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
    epoch_seconds_out = days * 86400 + hour * 3600 + minute * 60 + second;
    return true;
}

std::string ScopeParser::format_iso8601_utc(std::int64_t epoch_seconds) {
    if (epoch_seconds < 0) {
        epoch_seconds = 0;
    }
    const std::int64_t days = epoch_seconds / 86400;
    const std::int64_t rem = epoch_seconds % 86400;
    const int hour = static_cast<int>(rem / 3600);
    const int minute = static_cast<int>((rem % 3600) / 60);
    const int second = static_cast<int>(rem % 60);

    int year = 1970;
    unsigned month = 1;
    unsigned day = 1;
    civil_from_days(days, year, month, day);

    char buf[32];
    std::snprintf(
        buf,
        sizeof(buf),
        "%04d-%02u-%02uT%02d:%02d:%02dZ",
        year,
        month,
        day,
        hour,
        minute,
        second);
    return std::string(buf);
}

}  // namespace crs_guard