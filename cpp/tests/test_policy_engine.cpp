#include "crs_guard/policy_engine.hpp"
#include "crs_guard/scope_parser.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>

using namespace crs_guard;
using namespace crs_guard::test_helpers;

class PolicyEngineFixture : public ::testing::Test {
protected:
    PolicyEngine engine;
    ScopeParser parser;
    WindowsCngCryptoVerifier hasher;
    std::int64_t valid_now_epoch = 0;

    void SetUp() override {
        ASSERT_TRUE(ScopeParser::parse_iso8601_utc("2026-11-27T12:00:00Z", valid_now_epoch));
    }

    ScopeDocument parse_valid_scope() {
        const auto kp = generate_ephemeral_p256_keypair("policy-key-01");
        const auto raw = build_signed_scope_string(make_unsigned_valid_scope_json(), kp);
        const auto res = parser.parse_from_string(raw);
        EXPECT_TRUE(res.success);
        return *res.document;
    }
};

TEST_F(PolicyEngineFixture, AllowsAuthorizedReadOnlyActionInZone0) {
    const ScopeDocument scope = parse_valid_scope();
    const ActionRequest req = make_valid_request();

    const auto verdict = engine.evaluate(scope, req, valid_now_epoch, 30, "");
    EXPECT_EQ(verdict.decision, Decision::Allow);
    EXPECT_EQ(verdict.deny_reason, DenyReason::None);
    EXPECT_EQ(verdict.required_tier, ApprovalTier::Tier0_ReadOnly);
}

TEST_F(PolicyEngineFixture, RejectsExpiredAndNotYetValidScopes) {
    const ScopeDocument scope = parse_valid_scope();
    const ActionRequest req = make_valid_request();

    std::int64_t before_epoch = 0;
    ASSERT_TRUE(ScopeParser::parse_iso8601_utc("2026-10-01T00:00:00Z", before_epoch));
    const auto early_res = engine.evaluate(scope, req, before_epoch, 30, "");
    EXPECT_EQ(early_res.decision, Decision::Deny);
    EXPECT_EQ(early_res.deny_reason, DenyReason::ScopeNotYetValid);

    std::int64_t after_epoch = 0;
    ASSERT_TRUE(ScopeParser::parse_iso8601_utc("2027-01-15T00:00:00Z", after_epoch));
    const auto expired_res = engine.evaluate(scope, req, after_epoch, 30, "");
    EXPECT_EQ(expired_res.decision, Decision::Deny);
    EXPECT_EQ(expired_res.deny_reason, DenyReason::ScopeExpired);
}

TEST_F(PolicyEngineFixture, EnforcesPrecedenceWinningExclusionsAndPrefixBoundaries) {
    const ScopeDocument scope = parse_valid_scope();

    // Explicitly excluded subdirectory inside allowed directory -> DENY
    ActionRequest excluded_req = make_valid_request();
    excluded_req.target = "C:/Projects/CRS-Forge/lab/sample_app/secrets/api_key.txt";
    const auto excl_res = engine.evaluate(scope, excluded_req, valid_now_epoch, 30, "");
    EXPECT_EQ(excl_res.decision, Decision::Deny);
    EXPECT_EQ(excl_res.deny_reason, DenyReason::TargetExplicitlyExcluded);

    // Sibling folder sharing string prefix ("sample_app_evil") -> DENY
    ActionRequest prefix_trick_req = make_valid_request();
    prefix_trick_req.target = "C:/Projects/CRS-Forge/lab/sample_app_evil/exploit.cpp";
    const auto prefix_res = engine.evaluate(scope, prefix_trick_req, valid_now_epoch, 30, "");
    EXPECT_EQ(prefix_res.decision, Decision::Deny);
    EXPECT_EQ(prefix_res.deny_reason, DenyReason::TargetNotAllowlisted);
}

TEST_F(PolicyEngineFixture, EnforcesTier2ApprovalTokenForPatchGeneration) {
    const ScopeDocument scope = parse_valid_scope();

    ActionRequest patch_req = make_valid_request();
    patch_req.operation = OperationCategory::PatchGeneration;

    // 1. Missing raw token (even if caller passes matching hash) -> DENY
    const std::string good_hash = hasher.compute_sha256_hex("secret-approval-token-2026");
    const auto no_tok = engine.evaluate(scope, patch_req, valid_now_epoch, 30, good_hash);
    EXPECT_EQ(no_tok.decision, Decision::Deny);
    EXPECT_EQ(no_tok.deny_reason, DenyReason::InvalidApprovalToken);

    // 2. Wrong raw token -> DENY
    patch_req.approval_token = "wrong-token";
    const std::string wrong_hash = hasher.compute_sha256_hex(patch_req.approval_token);
    const auto bad_tok = engine.evaluate(scope, patch_req, valid_now_epoch, 30, wrong_hash);
    EXPECT_EQ(bad_tok.decision, Decision::Deny);
    EXPECT_EQ(bad_tok.deny_reason, DenyReason::InvalidApprovalToken);

    // 3. Valid raw token + tampered digest parameter -> DENY
    patch_req.approval_token = "secret-approval-token-2026";
    const auto tampered_hash_res = engine.evaluate(scope, patch_req, valid_now_epoch, 30, wrong_hash);
    EXPECT_EQ(tampered_hash_res.decision, Decision::Deny);
    EXPECT_EQ(tampered_hash_res.deny_reason, DenyReason::InvalidApprovalToken);

    // 4. Valid raw token + matching digest -> ALLOW
    const auto ok_tok = engine.evaluate(scope, patch_req, valid_now_epoch, 30, good_hash);
    EXPECT_EQ(ok_tok.decision, Decision::Allow);
    EXPECT_EQ(ok_tok.required_tier, ApprovalTier::Tier2_CodeModification);
}

TEST_F(PolicyEngineFixture, BlocksProhibitedCapabilitiesAcrossAllZones) {
    const ScopeDocument scope = parse_valid_scope();
    const OperationCategory prohibited[] = {
        OperationCategory::UnrestrictedPersistence,
        OperationCategory::LateralMovement,
        OperationCategory::CredentialTheft,
        OperationCategory::DestructiveExploitation
    };

    for (const auto op : prohibited) {
        ActionRequest req = make_valid_request();
        req.operation = op;
        const auto res = engine.evaluate(scope, req, valid_now_epoch, 30, "");
        EXPECT_EQ(res.decision, Decision::Deny);
        EXPECT_EQ(res.deny_reason, DenyReason::ProhibitedCapability);
    }
}
