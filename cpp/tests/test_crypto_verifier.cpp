#include "crs_guard/crypto_verifier.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>

using namespace crs_guard;
using namespace crs_guard::test_helpers;

TEST(CryptoVerifierTest, ComputesKnownSha256Digest) {
    WindowsCngCryptoVerifier verifier;
    // NIST standard SHA-256 test vector for empty string ""
    EXPECT_EQ(
        verifier.compute_sha256_hex(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    // NIST standard SHA-256 test vector for "abc"
    EXPECT_EQ(
        verifier.compute_sha256_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(CryptoVerifierTest, VerifiesValidEcdsaP256SignatureAndRejectsTampering) {
    WindowsCngCryptoVerifier verifier;
    const auto kp = generate_ephemeral_p256_keypair("unit-key-01");
    const std::string payload = "{\"authorized_project\":\"crs-forge-target-app\",\"scope_id\":\"scope-12345678\"}";
    const std::string sig_b64 = sign_payload_p1363_base64(payload, kp.private_ecc_blob);

    // Authentic payload + authentic signature -> valid
    const auto ok_res = verifier.verify_ecdsa_p256_sha256(payload, sig_b64, kp.public_key_spki_base64);
    EXPECT_TRUE(ok_res.valid) << ok_res.error_detail;

    // 1-byte modification in payload -> rejected
    std::string tampered_payload = payload;
    tampered_payload[5] = 'X';
    const auto tampered_res = verifier.verify_ecdsa_p256_sha256(
        tampered_payload, sig_b64, kp.public_key_spki_base64);
    EXPECT_FALSE(tampered_res.valid);

    // Wrong public key -> rejected
    const auto other_kp = generate_ephemeral_p256_keypair("other-key-02");
    const auto wrong_key_res = verifier.verify_ecdsa_p256_sha256(
        payload, sig_b64, other_kp.public_key_spki_base64);
    EXPECT_FALSE(wrong_key_res.valid);
}