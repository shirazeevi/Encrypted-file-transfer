// test_crypto.cpp
// Unit tests for client/src/Checksum.cpp and client/src/Encryption.cpp.
// The cksum values were produced by the real `cksum` command (GNU coreutils).

#include "Checksum.h"
#include "Encryption.h"
#include "TestFramework.h"

using namespace encryption;
using test::check;
using test::checkThrows;

namespace {

void testCksum()
{
    test::section("Cksum");
    check(cksum(test::bytesOf("")) == 4294967295u, "empty input = 4294967295");
    check(cksum(test::bytesOf("123456789")) == 930766865u, "\"123456789\" = 930766865");

    // Feeding in chunks must give the same result as one buffer.
    Bytes data(100000);
    for (size_t i = 0; i < data.size(); ++i) {
        data[i] = static_cast<uint8_t>((i * 31 + 7) & 0xFF);
    }
    Cksum incremental;
    const ByteView view(data);
    for (size_t offset = 0; offset < view.size(); offset += 4096) {
        incremental.update(view.subspan(offset, std::min<size_t>(4096, view.size() - offset)));
    }
    check(incremental.value() == cksum(data), "incremental == one-shot (100 KB)");
}

void testRsa()
{
    test::section("RSA");
    const RsaPrivateKey key = RsaPrivateKey::generate();
    const Bytes publicKey = key.publicKeyDer();
    check(publicKey.size() == RSA_PUBLIC_KEY_SIZE, "public key is 160 bytes");

    const Bytes aesKey(AES_KEY_SIZE, 0x42);
    const Bytes encrypted = rsaEncrypt(publicKey, aesKey);
    check(encrypted.size() == 128, "encrypted AES key is 128 bytes");
    check(key.decrypt(encrypted) == aesKey, "RSA decrypt(encrypt(x)) == x");

    const RsaPrivateKey reloaded = RsaPrivateKey::fromBase64(key.toBase64());
    check(reloaded.publicKeyDer() == publicKey, "private key Base64 round trip");
    check(key.toBase64().find('\n') == std::string::npos, "Base64 is a single line");

    Bytes tampered = encrypted;
    tampered[10] ^= 0x01;
    checkThrows<EncryptionError>([&] { key.decrypt(tampered); }, "rejects tampered ciphertext");
    checkThrows<EncryptionError>([&] { key.decrypt(Bytes(127)); }, "rejects wrong ciphertext size");
    checkThrows<EncryptionError>([] { RsaPrivateKey::fromBase64("bm90IGEga2V5"); },
                                 "rejects garbage private key");
}

void testAes()
{
    test::section("AES");
    const Bytes key(AES_KEY_SIZE, 0x11);

    for (const size_t size : {size_t{0}, size_t{1}, size_t{15}, size_t{16}, size_t{17}, size_t{100000}}) {
        const Bytes plain(size, 0x5A);
        const Bytes cipher = aesEncrypt(key, plain);
        check(cipher.size() == aesEncryptedSize(size) && aesDecrypt(key, cipher) == plain,
              "AES round trip, " + std::to_string(size) + " bytes");
    }

    // Streaming in odd-sized chunks must equal one-shot encryption.
    const Bytes plain(10000, 0x33);
    AesStreamEncryptor stream(key);
    Bytes streamed;
    const ByteView view(plain);
    for (size_t offset = 0; offset < view.size(); offset += 999) {
        const Bytes part = stream.update(view.subspan(offset, std::min<size_t>(999, view.size() - offset)));
        streamed.insert(streamed.end(), part.begin(), part.end());
    }
    const Bytes last = stream.finish();
    streamed.insert(streamed.end(), last.begin(), last.end());
    check(streamed == aesEncrypt(key, plain), "streaming == one-shot");

    // Known answer: AES-256-CBC, key=0x11*32, IV=0, plaintext "hello"
    // (value computed independently with PyCryptodome in tests/python).
    check(toBase64(aesEncrypt(key, test::bytesOf("hello"))) == "YGiCj0acfzuA7Uf1lwpKKw==",
          "known answer matches PyCryptodome");

    checkThrows<EncryptionError>([] { aesEncrypt(Bytes(16), Bytes(1)); }, "rejects 128-bit key");
    checkThrows<EncryptionError>([&] { aesDecrypt(key, Bytes(15)); }, "rejects partial block");
}

}  // namespace

void runCryptoTests()
{
    testCksum();
    testRsa();
    testAes();
}
