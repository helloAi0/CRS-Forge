#pragma once

#include <string>

namespace crs_guard {

struct CryptoVerificationResult {
    bool valid = false;
    std::string error_detail;
};

// Abstract cryptographic boundary (Section 6.1 & 6.4)
class ICryptoVerifier {
public:
    virtual ~ICryptoVerifier() = default;

    // Verifies an ECDSA P-256 signature over the SHA-256 digest of canonical_payload
    [[nodiscard]] virtual CryptoVerificationResult verify_ecdsa_p256_sha256(
        const std::string& canonical_payload,
        const std::string& signature_base64,
        const std::string& public_key_spki_base64) const = 0;

    // Computes lowercase hexadecimal SHA-256 digest of arbitrary UTF-8/binary bytes
    [[nodiscard]] virtual std::string compute_sha256_hex(const std::string& data) const = 0;
};

// Native Windows 11 CNG (bcrypt.lib + crypt32.lib) implementation
class WindowsCngCryptoVerifier final : public ICryptoVerifier {
public:
    WindowsCngCryptoVerifier() = default;
    ~WindowsCngCryptoVerifier() override = default;

    [[nodiscard]] CryptoVerificationResult verify_ecdsa_p256_sha256(
        const std::string& canonical_payload,
        const std::string& signature_base64,
        const std::string& public_key_spki_base64) const override;

    [[nodiscard]] std::string compute_sha256_hex(const std::string& data) const override;
};

}  // namespace crs_guard