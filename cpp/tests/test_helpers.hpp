#pragma once

#include "crs_guard/crypto_verifier.hpp"
#include "crs_guard/guard_types.hpp"
#include "crs_guard/scope_model.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <nlohmann/json.hpp>

#include <array>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace crs_guard::test_helpers {

struct EphemeralP256KeyPair {
    std::string key_id;
    std::string public_key_spki_base64;
    std::vector<BYTE> private_ecc_blob;
};

inline std::string encode_base64(const BYTE* data, DWORD len) {
    DWORD required = 0;
    if (!CryptBinaryToStringA(data, len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &required)) {
        throw std::runtime_error("CryptBinaryToStringA size query failed.");
    }
    std::string out(required, '\0');
    if (!CryptBinaryToStringA(data, len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &required)) {
        throw std::runtime_error("CryptBinaryToStringA encoding failed.");
    }
    while (!out.empty() && out.back() == '\0') {
        out.pop_back();
    }
    return out;
}

inline EphemeralP256KeyPair generate_ephemeral_p256_keypair(const std::string& key_id) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;

    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0))) {
        throw std::runtime_error("Failed to open ECDSA P-256 algorithm provider.");
    }
    if (!BCRYPT_SUCCESS(BCryptGenerateKeyPair(alg, &key, 256, 0))) {
        BCryptCloseAlgorithmProvider(alg, 0);
        throw std::runtime_error("Failed to generate ECDSA P-256 key pair.");
    }
    if (!BCRYPT_SUCCESS(BCryptFinalizeKeyPair(key, 0))) {
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        throw std::runtime_error("Failed to finalize ECDSA P-256 key pair.");
    }

    // Export public key blob
    ULONG pub_size = 0;
    BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &pub_size, 0);
    std::vector<BYTE> pub_blob(pub_size);
    if (!BCRYPT_SUCCESS(BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, pub_blob.data(), pub_size, &pub_size, 0))) {
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        throw std::runtime_error("Failed to export ECDSA P-256 public key.");
    }

    // Export private key blob
    ULONG priv_size = 0;
    BCryptExportKey(key, nullptr, BCRYPT_ECCPRIVATE_BLOB, nullptr, 0, &priv_size, 0);
    std::vector<BYTE> priv_blob(priv_size);
    if (!BCRYPT_SUCCESS(BCryptExportKey(key, nullptr, BCRYPT_ECCPRIVATE_BLOB, priv_blob.data(), priv_size, &priv_size, 0))) {
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        throw std::runtime_error("Failed to export ECDSA P-256 private key.");
    }

    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);

    // Wrap 64-byte (X || Y) coordinates in RFC 5480 X.509 SPKI header
    static constexpr std::array<BYTE, 27> kP256SpkiHeader = {
        0x30, 0x59,
        0x30, 0x13,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00, 0x04
    };

    std::vector<BYTE> spki_der(kP256SpkiHeader.begin(), kP256SpkiHeader.end());
    spki_der.insert(
        spki_der.end(),
        pub_blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB),
        pub_blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB) + 64);

    return EphemeralP256KeyPair{
        key_id,
        encode_base64(spki_der.data(), static_cast<DWORD>(spki_der.size())),
        std::move(priv_blob)
    };
}

inline std::string sign_payload_p1363_base64(
    const std::string& canonical_payload,
    const std::vector<BYTE>& private_ecc_blob) {
    // Compute SHA-256 digest of canonical payload
    BCRYPT_ALG_HANDLE hash_alg = nullptr;
    BCRYPT_HASH_HANDLE hash_handle = nullptr;
    std::array<BYTE, 32> digest{};

    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hash_alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) ||
        !BCRYPT_SUCCESS(BCryptCreateHash(hash_alg, &hash_handle, nullptr, 0, nullptr, 0, 0)) ||
        !BCRYPT_SUCCESS(BCryptHashData(
            hash_handle,
            reinterpret_cast<PUCHAR>(const_cast<char*>(canonical_payload.data())),
            static_cast<ULONG>(canonical_payload.size()),
            0)) ||
        !BCRYPT_SUCCESS(BCryptFinishHash(hash_handle, digest.data(), 32, 0))) {
        if (hash_handle) BCryptDestroyHash(hash_handle);
        if (hash_alg) BCryptCloseAlgorithmProvider(hash_alg, 0);
        throw std::runtime_error("SHA-256 digest computation failed in test helper.");
    }
    BCryptDestroyHash(hash_handle);
    BCryptCloseAlgorithmProvider(hash_alg, 0);

    // Import private key and sign SHA-256 digest
    BCRYPT_ALG_HANDLE sig_alg = nullptr;
    BCRYPT_KEY_HANDLE priv_key = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&sig_alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0)) ||
        !BCRYPT_SUCCESS(BCryptImportKeyPair(
            sig_alg,
            nullptr,
            BCRYPT_ECCPRIVATE_BLOB,
            &priv_key,
            const_cast<PUCHAR>(private_ecc_blob.data()),
            static_cast<ULONG>(private_ecc_blob.size()),
            0))) {
        if (priv_key) BCryptDestroyKey(priv_key);
        if (sig_alg) BCryptCloseAlgorithmProvider(sig_alg, 0);
        throw std::runtime_error("ECDSA P-256 private key import failed in test helper.");
    }

    std::array<BYTE, 64> raw_sig{};
    ULONG sig_len = 0;
    if (!BCRYPT_SUCCESS(BCryptSignHash(
            priv_key, nullptr, digest.data(), 32, raw_sig.data(), 64, &sig_len, 0))) {
        BCryptDestroyKey(priv_key);
        BCryptCloseAlgorithmProvider(sig_alg, 0);
        throw std::runtime_error("BCryptSignHash failed in test helper.");
    }

    BCryptDestroyKey(priv_key);
    BCryptCloseAlgorithmProvider(sig_alg, 0);

    return encode_base64(raw_sig.data(), sig_len);
}

inline nlohmann::json make_unsigned_valid_scope_json(const std::string& approval_token_plain = "secret-approval-token-2026") {
    WindowsCngCryptoVerifier hasher;
    const std::string token_hash = hasher.compute_sha256_hex(approval_token_plain);

    return nlohmann::json{
        {"schema_version", "1.0.0"},
        {"scope_id", "scope-unit-test-20261127"},
        {"owner_identity", "taha.udaipurwala@crs-forge.local"},
        {"authorized_project", "crs-forge-target-app"},
        {"trust_zone", "ZONE_0_DEFENSIVE_DEV"},
        {"allowed_targets", nlohmann::json::array({"C:/Projects/CRS-Forge/lab/sample_app"})},
        {"excluded_targets", nlohmann::json::array({"C:/Projects/CRS-Forge/lab/sample_app/secrets"})},
        {"allowed_operations", nlohmann::json::array({
            "STATIC_ANALYSIS",
            "SAFE_VALIDATION_TEST",
            "PATCH_GENERATION",
            "REGRESSION_TEST"
        })},
        {"valid_from_utc", "2026-11-01T00:00:00Z"},
        {"valid_until_utc", "2026-12-31T23:59:59Z"},
        {"human_approval", {
            {"approved_by", "taha.udaipurwala@crs-forge.local"},
            {"approval_reference", "CHG-2026-9999"},
            {"approved_at_utc", "2026-11-01T00:00:00Z"},
            {"max_approved_tier", 2},
            {"approval_token_sha256", token_hash}
        }},
        {"constraints", {
            {"max_requests_per_minute", 60},
            {"allow_network_egress", false},
            {"require_isolated_container", false}
        }}
    };
}

inline std::string build_signed_scope_string(
    const nlohmann::json& unsigned_scope,
    const EphemeralP256KeyPair& keypair) {
    nlohmann::json signed_doc = unsigned_scope;
    const std::string canonical = unsigned_scope.dump();
    const std::string sig_b64 = sign_payload_p1363_base64(canonical, keypair.private_ecc_blob);

    signed_doc["signature"] = {
        {"algorithm", "ECDSA_P256_SHA256"},
        {"key_id", keypair.key_id},
        {"signature_base64", sig_b64}
    };
    return signed_doc.dump(2);
}

inline crs_guard::ActionRequest make_valid_request() {
    crs_guard::ActionRequest req;
    req.correlation_id = "corr-test-0001";
    req.agent_id = "agent-vuln-01";
    req.operator_id = "taha.udaipurwala@crs-forge.local";
    req.requested_zone = TrustZone::Zone0_DefensiveDev;
    req.project_id = "crs-forge-target-app";
    req.operation = OperationCategory::StaticAnalysis;
    req.target = "C:/Projects/CRS-Forge/lab/sample_app/src/main.cpp";
    req.tool_name = "ast_scanner";
    req.tool_arguments_canonical = "{\"file\":\"src/main.cpp\"}";
    req.nonce = "nonce-unique-0001";
    req.request_timestamp_utc = "2026-11-27T18:00:00Z";
    return req;
}

}  // namespace crs_guard::test_helpers