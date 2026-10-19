// Encryption.cpp
// See Encryption.h. Every Crypto++ exception is converted to EncryptionError so
// callers deal with a single error type.

#include "Encryption.h"

#include <array>
#include <utility>

namespace encryption {

namespace {

using CryptoPP::byte;

// The assignment specifies a constant, all-zero IV.
constexpr std::array<byte, AES_BLOCK_SIZE> ZERO_IV{};

CryptoPP::AutoSeededRandomPool& rng()
{
    static CryptoPP::AutoSeededRandomPool pool;
    return pool;
}

void requireAesKey(ByteView key)
{
    if (key.size() != AES_KEY_SIZE) {
        throw EncryptionError("AES key must be " + std::to_string(AES_KEY_SIZE) + " bytes");
    }
}

}  // namespace

// ---- RSA -------------------------------------------------------------------

RsaPrivateKey::RsaPrivateKey(CryptoPP::RSA::PrivateKey key) : m_key(std::move(key)) {}

RsaPrivateKey RsaPrivateKey::generate()
{
    CryptoPP::RSA::PrivateKey key;
    key.Initialize(rng(), RSA_KEY_BITS);
    return RsaPrivateKey(std::move(key));
}

RsaPrivateKey RsaPrivateKey::fromBase64(const std::string& base64)
{
    const Bytes der = encryption::fromBase64(base64);
    CryptoPP::RSA::PrivateKey key;
    try {
        CryptoPP::ArraySource source(der.data(), der.size(), true);
        key.Load(source);
    } catch (const CryptoPP::Exception& e) {
        throw EncryptionError(std::string("invalid RSA private key: ") + e.what());
    }
    if (!key.Validate(rng(), 3) || key.GetModulus().BitCount() != RSA_KEY_BITS) {
        throw EncryptionError("RSA private key failed validation");
    }
    return RsaPrivateKey(std::move(key));
}

std::string RsaPrivateKey::toBase64() const
{
    Bytes der;
    CryptoPP::VectorSink sink(der);
    m_key.Save(sink);
    return encryption::toBase64(der);
}

Bytes RsaPrivateKey::publicKeyDer() const
{
    const CryptoPP::RSA::PublicKey publicKey(m_key);
    Bytes der;
    CryptoPP::VectorSink sink(der);
    publicKey.Save(sink);
    if (der.size() != RSA_PUBLIC_KEY_SIZE) {
        throw EncryptionError("unexpected public key size");
    }
    return der;
}

Bytes RsaPrivateKey::decrypt(ByteView ciphertext) const
{
    const CryptoPP::RSAES_OAEP_SHA_Decryptor decryptor(m_key);
    if (ciphertext.size() != decryptor.FixedCiphertextLength()) {
        throw EncryptionError("bad RSA ciphertext size");
    }
    Bytes plaintext(decryptor.MaxPlaintextLength(ciphertext.size()));
    CryptoPP::DecodingResult result;
    try {
        result = decryptor.Decrypt(rng(), ciphertext.data(), ciphertext.size(), plaintext.data());
    } catch (const CryptoPP::Exception& e) {
        throw EncryptionError(std::string("RSA decryption failed: ") + e.what());
    }
    if (!result.isValidCoding) {
        throw EncryptionError("RSA decryption failed");
    }
    plaintext.resize(result.messageLength);
    return plaintext;
}

Bytes rsaEncrypt(ByteView publicKeyDer, ByteView plaintext)
{
    try {
        CryptoPP::RSA::PublicKey publicKey;
        CryptoPP::ArraySource source(publicKeyDer.data(), publicKeyDer.size(), true);
        publicKey.Load(source);
        const CryptoPP::RSAES_OAEP_SHA_Encryptor encryptor(publicKey);
        Bytes ciphertext(encryptor.CiphertextLength(plaintext.size()));
        encryptor.Encrypt(rng(), plaintext.data(), plaintext.size(), ciphertext.data());
        return ciphertext;
    } catch (const CryptoPP::Exception& e) {
        throw EncryptionError(std::string("RSA encryption failed: ") + e.what());
    }
}

// ---- AES -------------------------------------------------------------------

uint64_t aesEncryptedSize(uint64_t plainSize)
{
    return (plainSize / AES_BLOCK_SIZE + 1) * AES_BLOCK_SIZE;
}

AesStreamEncryptor::AesStreamEncryptor(ByteView key)
{
    requireAesKey(key);
    m_cipher.SetKeyWithIV(key.data(), key.size(), ZERO_IV.data(), ZERO_IV.size());
    // The filter takes ownership of the sink; the sink writes into m_output.
    m_filter = std::make_unique<CryptoPP::StreamTransformationFilter>(
        m_cipher, new CryptoPP::VectorSink(m_output),
        CryptoPP::BlockPaddingSchemeDef::PKCS_PADDING);
}

AesStreamEncryptor::~AesStreamEncryptor() = default;

Bytes AesStreamEncryptor::update(ByteView chunk)
{
    if (m_finished) {
        throw EncryptionError("encryptor already finished");
    }
    m_filter->Put(chunk.data(), chunk.size());
    return std::exchange(m_output, Bytes{});
}

Bytes AesStreamEncryptor::finish()
{
    if (m_finished) {
        throw EncryptionError("encryptor already finished");
    }
    m_finished = true;
    m_filter->MessageEnd();
    return std::exchange(m_output, Bytes{});
}

Bytes aesEncrypt(ByteView key, ByteView plaintext)
{
    AesStreamEncryptor encryptor(key);
    Bytes out = encryptor.update(plaintext);
    const Bytes last = encryptor.finish();
    out.insert(out.end(), last.begin(), last.end());
    return out;
}

Bytes aesDecrypt(ByteView key, ByteView ciphertext)
{
    requireAesKey(key);
    Bytes plaintext;
    try {
        CryptoPP::CBC_Mode<CryptoPP::AES>::Decryption cipher;
        cipher.SetKeyWithIV(key.data(), key.size(), ZERO_IV.data(), ZERO_IV.size());
        CryptoPP::ArraySource source(
            ciphertext.data(), ciphertext.size(), true,
            new CryptoPP::StreamTransformationFilter(
                cipher, new CryptoPP::VectorSink(plaintext),
                CryptoPP::BlockPaddingSchemeDef::PKCS_PADDING));
    } catch (const CryptoPP::Exception& e) {
        throw EncryptionError(std::string("AES decryption failed: ") + e.what());
    }
    return plaintext;
}

// ---- Base64 ----------------------------------------------------------------

std::string toBase64(ByteView data)
{
    std::string text;
    constexpr bool insertLineBreaks = false;  // me.info needs a single line
    CryptoPP::ArraySource source(
        data.data(), data.size(), true,
        new CryptoPP::Base64Encoder(new CryptoPP::StringSink(text), insertLineBreaks));
    return text;
}

Bytes fromBase64(const std::string& text)
{
    Bytes data;
    CryptoPP::StringSource source(
        text, true, new CryptoPP::Base64Decoder(new CryptoPP::VectorSink(data)));
    if (data.empty()) {
        throw EncryptionError("invalid Base64 data");
    }
    return data;
}

}  // namespace encryption
