#include "crs_guard/audit_logger.hpp"

#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>
#include <string>

using namespace crs_guard;

TEST(AuditLoggerTest, WritesHashChainedRecordsAndDetectsFileTampering) {
    const std::filesystem::path log_path =
        std::filesystem::temp_directory_path() / "crs_forge_test_audit_chain.jsonl";
    std::error_code ec;
    std::filesystem::remove(log_path, ec);

    {
        FileAuditLogger logger(log_path);

        AuditEvent e1;
        e1.timestamp_utc = "2026-11-27T18:00:00Z";
        e1.actor_id = "agent-recon-01";
        e1.trust_zone = TrustZone::Zone0_DefensiveDev;
        e1.requested_operation = OperationCategory::StaticAnalysis;
        e1.target_id = "c:/Projects/CRS-Forge/lab/sample_app/main.cpp";
        e1.scope_id = "scope-unit-test-20261127";
        e1.authorization_decision = Decision::Allow;
        e1.policy_rule_responsible = "RULE-99-AUTHORIZED";
        e1.approval_status = "TIER_0_1_AUTO_SATISFIED";
        e1.execution_result = "PERMITTED_FOR_EXECUTION";
        e1.correlation_id = "corr-001";
        ASSERT_TRUE(logger.append_event(e1));
        EXPECT_EQ(e1.sequence_number, 1u);
        EXPECT_EQ(e1.entry_hash.size(), 64u);

        AuditEvent e2 = e1;
        e2.correlation_id = "corr-002";
        e2.authorization_decision = Decision::Deny;
        e2.policy_rule_responsible = "RULE-12-TARGET-BOUNDARY";
        e2.execution_result = "BLOCKED_BY_GUARD";
        e2.error_details = "TargetExplicitlyExcluded";
        ASSERT_TRUE(logger.append_event(e2));
        EXPECT_EQ(e2.sequence_number, 2u);
        EXPECT_EQ(e2.previous_entry_hash, e1.entry_hash);

        std::string err;
        EXPECT_TRUE(logger.verify_chain_integrity(err)) << err;
    }

    // Tamper with a single character in the persisted JSONL file
    std::ifstream in(log_path, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();

    const std::size_t pos = content.find("ALLOW");
    ASSERT_NE(pos, std::string::npos);
    content.replace(pos, 5, "DENY!");

    std::ofstream out(log_path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();

    // Re-opening logger must detect tampered chain and fail closed on new appends
    FileAuditLogger tampered_logger(log_path);
    std::string tamper_err;
    EXPECT_FALSE(tampered_logger.verify_chain_integrity(tamper_err));

    AuditEvent e3;
    e3.correlation_id = "corr-003";
    EXPECT_FALSE(tampered_logger.append_event(e3));

    std::filesystem::remove(log_path, ec);
}