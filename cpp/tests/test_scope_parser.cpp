#include "crs_guard/scope_parser.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>

using namespace crs_guard;
using namespace crs_guard::test_helpers;

TEST(ScopeParserTest, RejectsMissingScopeFileFailClosed) {
    ScopeParser parser;
    const auto result = parser.parse_from_file("C:/nonexistent_dir_crs_forge/missing_scope.json");
    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.error_reason, DenyReason::ScopeMissing);
}

TEST(ScopeParserTest, RejectsEmptyAndMalformedJson) {
    ScopeParser parser;

    const auto empty_res = parser.parse_from_string("");
    EXPECT_FALSE(empty_res.success);
    EXPECT_EQ(empty_res.error_reason, DenyReason::ScopeMalformed);

    const auto broken_res = parser.parse_from_string("{ \"schema_version\": \"1.0.0\", broken ");
    EXPECT_FALSE(broken_res.success);
    EXPECT_EQ(broken_res.error_reason, DenyReason::ScopeMalformed);
}

TEST(ScopeParserTest, RejectsUnknownInjectedFields) {
    ScopeParser parser;
    const auto kp = generate_ephemeral_p256_keypair("test-key-01");
    auto doc = make_unsigned_valid_scope_json();
    doc["admin_override"] = true;  // Unknown field must be rejected

    const std::string signed_str = build_signed_scope_string(doc, kp);
    const auto res = parser.parse_from_string(signed_str);
    EXPECT_FALSE(res.success);
    EXPECT_EQ(res.error_reason, DenyReason::ScopeSchemaInvalid);
}

TEST(ScopeParserTest, RejectsReversedValidityTimestamps) {
    ScopeParser parser;
    const auto kp = generate_ephemeral_p256_keypair("test-key-01");
    auto doc = make_unsigned_valid_scope_json();
    doc["valid_from_utc"] = "2026-12-31T23:59:59Z";
    doc["valid_until_utc"] = "2026-11-01T00:00:00Z";

    const std::string signed_str = build_signed_scope_string(doc, kp);
    const auto res = parser.parse_from_string(signed_str);
    EXPECT_FALSE(res.success);
    EXPECT_EQ(res.error_reason, DenyReason::ScopeSchemaInvalid);
}

TEST(ScopeParserTest, NormalizesPathsAndBlocksTraversalOrUnicode) {
    std::string norm;
    DenyReason err = DenyReason::None;
    std::string detail;

    // Valid Windows path normalization
    EXPECT_TRUE(ScopeParser::normalize_and_validate_target(
        "C:\\Projects\\CRS-Forge\\\\lab\\sample_app\\", norm, err, detail));
    EXPECT_EQ(norm, "c:/Projects/CRS-Forge/lab/sample_app");

    // Path traversal blocked
    EXPECT_FALSE(ScopeParser::normalize_and_validate_target(
        "C:/Projects/CRS-Forge/lab/../../Windows/System32", norm, err, detail));
    EXPECT_EQ(err, DenyReason::PathTraversalDetected);

    // URL-encoded traversal blocked
    EXPECT_FALSE(ScopeParser::normalize_and_validate_target(
        "C:/Projects/CRS-Forge/%2e%2e/secrets", norm, err, detail));
    EXPECT_EQ(err, DenyReason::PathTraversalDetected);

    // Non-ASCII Unicode homoglyph blocked
    const std::string cyrillic_a = "C:/Projects/CRS-Forge/l\xD0\xB0" "b/sample_app";
    EXPECT_FALSE(ScopeParser::normalize_and_validate_target(cyrillic_a, norm, err, detail));
    EXPECT_EQ(err, DenyReason::UnicodeNormalizationAnomaly);
}

TEST(ScopeParserTest, ParsesValidSignedScopeAndProducesCanonicalPayload) {
    ScopeParser parser;
    const auto kp = generate_ephemeral_p256_keypair("test-key-01");
    const auto unsigned_doc = make_unsigned_valid_scope_json();
    const std::string signed_str = build_signed_scope_string(unsigned_doc, kp);

    const auto res = parser.parse_from_string(signed_str);
    ASSERT_TRUE(res.success);
    ASSERT_TRUE(res.document.has_value());
    EXPECT_EQ(res.document->scope_id, "scope-unit-test-20261127");
    EXPECT_EQ(res.document->trust_zone, TrustZone::Zone0_DefensiveDev);
    EXPECT_EQ(res.document->canonical_signed_payload, unsigned_doc.dump());
}