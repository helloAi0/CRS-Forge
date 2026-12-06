#include "crs_guard/crypto_verifier.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <array>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <vector>

namespace crs_guard {
namespace {

// RFC 5480 X.509 SubjectPublicKeyInfo header for uncompressed NIST P-256 (secp256r1)
constexpr std::array<BYTE, 27> kP256SpkiHeader = {
    0x30, 0x59,
    0x30, 0x13,
    0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00, 0x04
};

struct AlgHandleGuard {
    BCRYPT_ALG_HANDLE handle = nullptr;
    ~AlgHandleGuard() {
        if (handle != nullptr) {
            BCryptCloseAlgorithmProvider(handle, 0);
        }
    }
};

struct HashHandleGuard {
    BCRYPT_HASH_HANDLE handle = nullptr;
    ~HashHandleGuard() {
        if (handle != nullptr) {
            BCryptDestroyHash(handle);
        }
    }
};

struct KeyHandleGuard {
    BCRYPT_KEY_HANDLE handle = nullptr;
    ~KeyHandleGuard() {
        if (handle != nullptr) {
            BCryptDestroyKey(handle);
        }
    }
};

bool decode_base64(const std::string& input, std::vector<BYTE>& output) {
    if (input.empty()) {
        return false;
    }
    DWORD required_len = 0;
    if (!CryptStringToBinaryA(
            input.c_str(),
            static_cast<DWORD>(input.size()),
            CRYPT_STRING_BASE64,
            nullptr,
            &required_len,
            nullptr,
            nullptr)) {
        return false;
    }
    if (required_len == 0) {
        return false;
    }
    output.resize(required_len);
    if (!CryptStringToBinaryA(
            input.c_str(),
            static_cast<DWORD>(input.size()),
            CRYPT_STRING_BASE64,
            output.data(),
            &required_len,
            nullptr,
            nullptr)) {
        output.clear();
        return false;
    }
    output.resize(required_len);
    return true;
}

bool compute_sha256_bytes(const std::string& data, std::array<BYTE, 32>& digest_out) {
    AlgHandleGuard alg;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(
            &alg.handle, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        return false;
    }

    HashHandleGuard hash;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(
            alg.handle, &hash.handle, nullptr, 0, nullptr, 0, 0))) {
        return false;
    }

    if (!data.empty()) {
        if (!BCRYPT_SUCCESS(BCryptHashData(
                hash.handle,
                reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
                static_cast<ULONG>(data.size()),
                0))) {
            return false;
        }
    }

    return BCRYPT_SUCCESS(BCryptFinishHash(
        hash.handle, digest_out.data(), static_cast<ULONG>(digest_out.size()), 0));
}

// Converts an ASN.1 DER-encoded ECDSA signature into 64-byte IEEE P1363 (r || s)
bool parse_der_ecdsa_to_p1363(const std::vector<BYTE>& der, std::array<BYTE, 64>& p1363_out) {
    p1363_out.fill(0);
    if (der.size() < 8 || der[0] != 0x30) {
        return false;
    }
    std::size_t idx = 1;
    std::size_t seq_len = der[idx++];
    if (seq_len & 0x80) {
        std::size_t len_bytes = seq_len & 0x7F;
        if (len_bytes != 1 || idx >= der.size()) {
            return false;
        }
        seq_len = der[idx++];
    }
    if (idx + seq_len != der.size()) {
        return false;
    }

    auto extract_int_32 = [&](BYTE* dest32) -> bool {
        if (idx + 2 > der.size() || der[idx] != 0x02) {
            return false;
        }
        ++idx;
        std::size_t int_len = der[idx++];
        if (int_len == 0 || idx + int_len > der.size()) {
            return false;
        }
        // Strip leading sign-padding 0x00 byte if present
        std::size_t val_offset = idx;
        std::size_t val_len = int_len;
        if (der[val_offset] == 0x00 && val_len > 1) {
            ++val_offset;
            --val_len;
        }
        if (val_len > 32) {
            return false;
        }
        std::memcpy(dest32 + (32 - val_len), der.data() + val_offset, val_len);
        idx += int_len;
        return true;
    };

    if (!extract_int_32(p1363_out.data()) || !extract_int_32(p1363_out.data() + 32)) {
        return false;
    }
    return idx == der.size();
}

}  // namespace

std::string WindowsCngCryptoVerifier::compute_sha256_hex(const std::string& data) const {
    std::array<BYTE, 32> digest{};
    if (!compute_sha256_bytes(data, digest)) {
        return "";
    }

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (BYTE b : digest) {
        oss << std::setw(2) << static_cast<unsigned int>(b);
    }
    return oss.str();
}

CryptoVerificationResult WindowsCngCryptoVerifier::verify_ecdsa_p256_sha256(
    const std::string& canonical_payload,
    const std::string& signature_base64,
    const std::string& public_key_spki_base64) const {
    if (canonical_payload.empty()) {
        return {false, "Canonical payload is empty."};
    }

    std::vector<BYTE> spki_der;
    if (!decode_base64(public_key_spki_base64, spki_der)) {
        return {false, "Public key is not valid Base64."};
    }

    // Expect 27-byte RFC 5480 P-256 SPKI header + 64-byte uncompressed (X || Y) = 91 bytes
    if (spki_der.size() != kP256SpkiHeader.size() + 64 ||
        !std::equal(kP256SpkiHeader.begin(), kP256SpkiHeader.end(), spki_der.begin())) {
        return {false, "Public key does not match expected X.509 SPKI ECDSA P-256 format."};
    }

    std::vector<BYTE> sig_bytes;
    if (!decode_base64(signature_base64, sig_bytes)) {
        return {false, "Signature is not valid Base64."};
    }

    std::array<BYTE, 64> raw_sig{};
    if (sig_bytes.size() == 64) {
        std::memcpy(raw_sig.data(), sig_bytes.data(), 64);
    } else if (!parse_der_ecdsa_to_p1363(sig_bytes, raw_sig)) {
        return {false, "Signature must be 64-byte IEEE P1363 or valid ASN.1 DER ECDSA P-256."};
    }

    std::array<BYTE, 32> digest{};
    if (!compute_sha256_bytes(canonical_payload, digest)) {
        return {false, "Windows CNG SHA-256 hashing failed."};
    }

    // Build BCRYPT_ECCKEY_BLOB (header + 32-byte X + 32-byte Y)
    std::vector<BYTE> key_blob(sizeof(BCRYPT_ECCKEY_BLOB) + 64);
    auto* header = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(key_blob.data());
    header->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    header->cbKey = 32;
    std::memcpy(key_blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), spki_der.data() + kP256SpkiHeader.size(), 64);

    AlgHandleGuard alg;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(
            &alg.handle, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0))) {
        return {false, "Failed to open Windows CNG ECDSA_P256 provider."};
    }

    KeyHandleGuard key;
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(
            alg.handle,
            nullptr,
            BCRYPT_ECCPUBLIC_BLOB,
            &key.handle,
            key_blob.data(),
            static_cast<ULONG>(key_blob.size()),
            0))) {
        return {false, "Failed to import ECDSA P-256 public key into Windows CNG."};
    }

    NTSTATUS status = BCryptVerifySignature(
        key.handle,
        nullptr,
        digest.data(),
        static_cast<ULONG>(digest.size()),
        raw_sig.data(),
        static_cast<ULONG>(raw_sig.size()),
        0);

    if (!BCRYPT_SUCCESS(status)) {
        return {false, "ECDSA P-256 cryptographic signature verification failed."};
    }

    return {true, ""};
}

}  // namespace crs_guard