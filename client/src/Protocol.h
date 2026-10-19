// Protocol.h
// Binary protocol between the client and the server.
//
// All numeric fields are unsigned little-endian. Strings are fixed-size ASCII,
// null terminated and zero padded. Values are serialized byte-by-byte with
// shifts, so the result does not depend on the CPU's endianness (Intel / ARM).
//
// Request  = client_id (16) | version (1) | code (2) | payload_size (4) | payload
// Response = version (1) | code (2) | payload_size (4) | payload

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace protocol {

using Bytes = std::vector<uint8_t>;
using ByteView = std::span<const uint8_t>;

constexpr uint8_t CLIENT_VERSION = 3;

// Field sizes (bytes)
constexpr size_t CLIENT_ID_SIZE = 16;
constexpr size_t NAME_SIZE = 255;
constexpr size_t PUBLIC_KEY_SIZE = 160;
constexpr size_t VERSION_SIZE = sizeof(uint8_t);
constexpr size_t CODE_SIZE = sizeof(uint16_t);
constexpr size_t PAYLOAD_SIZE_SIZE = sizeof(uint32_t);
constexpr size_t FILE_SIZE_FIELD_SIZE = sizeof(uint32_t);     // content / orig size
constexpr size_t PACKET_NUMBER_SIZE = sizeof(uint16_t);       // packet number / total
constexpr size_t CKSUM_SIZE = sizeof(uint32_t);

constexpr size_t REQUEST_HEADER_SIZE =
    CLIENT_ID_SIZE + VERSION_SIZE + CODE_SIZE + PAYLOAD_SIZE_SIZE;                 // 23
constexpr size_t RESPONSE_HEADER_SIZE = VERSION_SIZE + CODE_SIZE + PAYLOAD_SIZE_SIZE;  // 7
constexpr size_t FILE_PAYLOAD_PREFIX_SIZE =
    2 * FILE_SIZE_FIELD_SIZE + 2 * PACKET_NUMBER_SIZE + NAME_SIZE;                 // 267
constexpr size_t CRC_PAYLOAD_SIZE =
    CLIENT_ID_SIZE + FILE_SIZE_FIELD_SIZE + NAME_SIZE + CKSUM_SIZE;                // 279

static_assert(REQUEST_HEADER_SIZE == 23 && RESPONSE_HEADER_SIZE == 7);
static_assert(FILE_PAYLOAD_PREFIX_SIZE == 267 && CRC_PAYLOAD_SIZE == 279);

using ClientId = std::array<uint8_t, CLIENT_ID_SIZE>;

enum class RequestCode : uint16_t {
    Register = 825,
    SendPublicKey = 826,
    Reconnect = 827,
    SendFile = 828,
    CrcOk = 900,
    CrcRetry = 901,
    CrcAbort = 902,
};

enum class ResponseCode : uint16_t {
    RegisterOk = 1600,
    RegisterFailed = 1601,
    AesKey = 1602,
    FileCrc = 1603,
    Ack = 1604,
    ReconnectOk = 1605,
    ReconnectRejected = 1606,
    GeneralError = 1607,
};

// Thrown when data does not match the protocol (bad sizes, bad strings...).
class ProtocolError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// ---- Requests (client -> server) -------------------------------------------

Bytes buildRegisterRequest(const std::string& name);
Bytes buildPublicKeyRequest(const ClientId& id, const std::string& name, ByteView publicKey);
Bytes buildReconnectRequest(const ClientId& id, const std::string& name);

struct FilePacket {
    uint32_t contentSize;   // total encrypted file size
    uint32_t origFileSize;  // file size before encryption
    uint16_t packetNumber;  // 1-based index of this packet
    uint16_t totalPackets;
    std::string fileName;
    ByteView content;       // encrypted chunk carried by this packet
};
Bytes buildFileRequest(const ClientId& id, const FilePacket& packet);

// code must be CrcOk, CrcRetry or CrcAbort
Bytes buildCrcRequest(const ClientId& id, RequestCode code, const std::string& fileName);

// ---- Responses (server -> client) ------------------------------------------

struct ResponseHeader {
    uint8_t version;
    uint16_t code;
    uint32_t payloadSize;
};
ResponseHeader parseResponseHeader(ByteView data);

// Payload of 1600 / 1604 / 1606
ClientId parseClientIdPayload(ByteView payload);

// Payload of 1602 / 1605
struct AesKeyPayload {
    ClientId clientId;
    Bytes encryptedKey;
};
AesKeyPayload parseAesKeyPayload(ByteView payload);

// Payload of 1603
struct CrcPayload {
    ClientId clientId;
    uint32_t contentSize;
    std::string fileName;
    uint32_t cksum;
};
CrcPayload parseCrcPayload(ByteView payload);

// ---- Helpers (exposed for tests) -------------------------------------------

// Encodes text into a fixed-size null-terminated zero-padded ASCII field.
void appendString(Bytes& out, const std::string& text, size_t fieldSize = NAME_SIZE);
// Decodes a fixed-size field; requires a null terminator and printable ASCII.
std::string decodeString(ByteView field);

}  // namespace protocol
