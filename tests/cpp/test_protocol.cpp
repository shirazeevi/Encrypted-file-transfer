// test_protocol.cpp
// Unit tests for client/src/Protocol.cpp.
//
// The expected byte strings are written by hand from the assignment tables and
// are identical to the vectors in tests/python/test_protocol.py, so passing
// both test suites proves the client and the server agree on the wire format.

#include "Protocol.h"
#include "TestFramework.h"

using namespace protocol;
using test::check;
using test::concat;
using test::hex;

namespace {

void checkThrows(const std::function<void()>& action, const std::string& what)
{
    test::checkThrows<ProtocolError>(action, what);
}

Bytes nameField(const std::string& text)
{
    Bytes out(text.begin(), text.end());
    out.resize(NAME_SIZE, 0);
    return out;
}

const Bytes ZERO_ID(CLIENT_ID_SIZE, 0);
const Bytes TEST_ID = hex("000102030405060708090a0b0c0d0e0f");

ClientId toClientId(const Bytes& bytes)
{
    ClientId id{};
    std::copy(bytes.begin(), bytes.end(), id.begin());
    return id;
}

// ---- Shared test vectors (same values in tests/python/test_protocol.py) ----
const Bytes VECTOR_REGISTER = concat({ZERO_ID, hex("03" "3903" "ff000000"), nameField("Alice")});
const Bytes VECTOR_CRC_OK = concat({TEST_ID, hex("03" "8403" "ff000000"), nameField("a.bin")});
const Bytes VECTOR_FILE = concat({TEST_ID, hex("03" "3c03" "0f010000"),
                                  hex("20000000" "14000000" "0100" "0200"),
                                  nameField("a.bin"), hex("deadbeef")});
const Bytes VECTOR_CRC_RESPONSE = concat({hex("03" "4306" "17010000"), TEST_ID, hex("20000000"),
                                          nameField("a.bin"), hex("78563412")});

void testSizes()
{
    std::cout << "Sizes\n";
    check(REQUEST_HEADER_SIZE == 23, "request header is 23 bytes");
    check(RESPONSE_HEADER_SIZE == 7, "response header is 7 bytes");
}

void testStrings()
{
    std::cout << "Strings\n";
    Bytes field;
    appendString(field, "Michael Jackson");
    check(field.size() == NAME_SIZE, "string field is 255 bytes");
    check(decodeString(field) == "Michael Jackson", "string round trip");

    Bytes maxField;
    appendString(maxField, std::string(254, 'x'));
    check(maxField.size() == NAME_SIZE, "254 chars + null fits");

    Bytes scratch;
    checkThrows([&] { appendString(scratch, std::string(255, 'x')); }, "rejects 255 chars");
    checkThrows([&] { appendString(scratch, ""); }, "rejects empty string");
    checkThrows([&] { appendString(scratch, "tab\there"); }, "rejects control chars");
    checkThrows([&] { appendString(scratch, "\xd7\xa9"); }, "rejects non-ASCII");
    checkThrows([&] { decodeString(Bytes(NAME_SIZE, 'x')); }, "decode requires null terminator");
    checkThrows([&] { decodeString(Bytes(NAME_SIZE, 0)); }, "decode rejects empty");
}

void testRequests()
{
    std::cout << "Requests\n";
    check(buildRegisterRequest("Alice") == VECTOR_REGISTER, "825 register matches vector");
    check(buildCrcRequest(toClientId(TEST_ID), RequestCode::CrcOk, "a.bin") == VECTOR_CRC_OK,
          "900 CRC ok matches vector");

    const Bytes content = hex("deadbeef");
    const FilePacket packet{32, 20, 1, 2, "a.bin", content};
    check(buildFileRequest(toClientId(TEST_ID), packet) == VECTOR_FILE, "828 file matches vector");

    const Bytes publicKey(PUBLIC_KEY_SIZE, 0xAB);
    const Bytes keyRequest = buildPublicKeyRequest(toClientId(TEST_ID), "Bob", publicKey);
    check(keyRequest.size() == REQUEST_HEADER_SIZE + NAME_SIZE + PUBLIC_KEY_SIZE,
          "826 public key request size");

    const ClientId id = toClientId(TEST_ID);
    checkThrows([&] { buildPublicKeyRequest(id, "Bob", Bytes(159)); }, "rejects 159-byte key");
    checkThrows([&] { buildFileRequest(id, FilePacket{32, 20, 0, 2, "a.bin", content}); },
                "rejects packet 0");
    checkThrows([&] { buildFileRequest(id, FilePacket{32, 20, 3, 2, "a.bin", content}); },
                "rejects packet > total");
    checkThrows([&] { buildCrcRequest(id, RequestCode::Register, "a.bin"); },
                "rejects non-CRC code");
}

void testResponses()
{
    std::cout << "Responses\n";
    const ByteView all(VECTOR_CRC_RESPONSE);
    const ResponseHeader header = parseResponseHeader(all.first(RESPONSE_HEADER_SIZE));
    check(header.version == 3, "1603 version");
    check(header.code == static_cast<uint16_t>(ResponseCode::FileCrc), "1603 code");
    check(header.payloadSize == 279, "1603 payload size");

    const CrcPayload crc = parseCrcPayload(all.subspan(RESPONSE_HEADER_SIZE));
    check(crc.clientId == toClientId(TEST_ID), "1603 client id");
    check(crc.contentSize == 32, "1603 content size");
    check(crc.fileName == "a.bin", "1603 file name");
    check(crc.cksum == 0x12345678, "1603 cksum");

    const AesKeyPayload aes = parseAesKeyPayload(concat({TEST_ID, Bytes(128, 0x55)}));
    check(aes.clientId == toClientId(TEST_ID) && aes.encryptedKey.size() == 128,
          "1602 AES key payload");

    checkThrows([&] { parseResponseHeader(Bytes(6)); }, "rejects short header");
    checkThrows([&] { parseClientIdPayload(Bytes(15)); }, "rejects short client id");
    checkThrows([&] { parseAesKeyPayload(Bytes(16)); }, "rejects AES payload without key");
    checkThrows([&] { parseCrcPayload(Bytes(278)); }, "rejects short CRC payload");
}

}  // namespace

void runProtocolTests()
{
    testSizes();
    testStrings();
    testRequests();
    testResponses();
}
