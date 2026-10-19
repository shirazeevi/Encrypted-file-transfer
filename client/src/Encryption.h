// Encryption.h
// Client-side cryptography (Crypto++).
//
// - RSA-1024, OAEP with SHA-1: the server encrypts the AES key with our public
//   key; we decrypt it with our private key.
// - AES-256-CBC, all-zero IV (as required), PKCS#7 padding: file encryption.
// - Base64: the private key is stored in me.info / priv.key as Base64 text.

#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "CryptoppIncludes.h"

namespace encryption {

using Bytes = std::vector<uint8_t>;
using ByteView = std::span<const uint8_t>;

constexpr unsigned RSA_KEY_BITS = 1024;
constexpr size_t RSA_PUBLIC_KEY_SIZE = 160;  // X.509 DER encoding of a 1024-bit key
constexpr size_t AES_KEY_SIZE = 32;          // 256 bits
constexpr size_t AES_BLOCK_SIZE = CryptoPP::AES::BLOCKSIZE;  // 16

class EncryptionError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// ---- RSA -------------------------------------------------------------------

class RsaPrivateKey {
public:
    // Generates a new random 1024-bit key pair.
    static RsaPrivateKey generate();
    // Loads a key previously produced by toBase64(). Throws on invalid input.
    static RsaPrivateKey fromBase64(const std::string& base64);

    std::string toBase64() const;      // private key, DER, Base64 (single line)
    Bytes publicKeyDer() const;        // public key, X.509 DER, 160 bytes
    Bytes decrypt(ByteView ciphertext) const;

private:
    explicit RsaPrivateKey(CryptoPP::RSA::PrivateKey key);
    CryptoPP::RSA::PrivateKey m_key;
};

// Encrypts with a public key (used by tests to emulate the server).
Bytes rsaEncrypt(ByteView publicKeyDer, ByteView plaintext);

// ---- AES -------------------------------------------------------------------

// Size of the ciphertext for plainSize bytes (PKCS#7 always adds 1..16 bytes).
// Lets the client know the total encrypted size before encrypting.
uint64_t aesEncryptedSize(uint64_t plainSize);

// Encrypts a stream chunk by chunk, so large files are never fully in memory.
class AesStreamEncryptor {
public:
    explicit AesStreamEncryptor(ByteView key);
    ~AesStreamEncryptor();
    AesStreamEncryptor(const AesStreamEncryptor&) = delete;
    AesStreamEncryptor& operator=(const AesStreamEncryptor&) = delete;

    Bytes update(ByteView chunk);  // returns the ciphertext ready so far
    Bytes finish();                // returns the last (padded) block(s)

private:
    CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption m_cipher;
    Bytes m_output;
    std::unique_ptr<CryptoPP::StreamTransformationFilter> m_filter;
    bool m_finished = false;
};

Bytes aesEncrypt(ByteView key, ByteView plaintext);
Bytes aesDecrypt(ByteView key, ByteView ciphertext);  // used by tests

// ---- Base64 ----------------------------------------------------------------

std::string toBase64(ByteView data);
Bytes fromBase64(const std::string& text);

}  // namespace encryption
