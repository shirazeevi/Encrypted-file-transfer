// Protocol.cpp
// Serialization / parsing of protocol messages. See Protocol.h.

#include "Protocol.h"

#include <algorithm>
#include <limits>
#include <type_traits>

namespace protocol {

namespace {

constexpr unsigned BITS_PER_BYTE = 8;
constexpr unsigned BYTE_MASK = 0xFF;

// Little-endian, one byte at a time: independent of the CPU's own byte order.
template <typename T>
void appendLittleEndian(Bytes& out, T value)
{
    static_assert(std::is_unsigned_v<T>, "protocol numbers are unsigned");
    for (size_t i = 0; i < sizeof(T); ++i) {
        out.push_back(static_cast<uint8_t>((value >> (BITS_PER_BYTE * i)) & BYTE_MASK));
    }
}

template <typename T>
T readLittleEndian(ByteView data, size_t offset)
{
    static_assert(std::is_unsigned_v<T>, "protocol numbers are unsigned");
    T value = 0;
    for (size_t i = 0; i < sizeof(T); ++i) {
        value |= static_cast<T>(static_cast<T>(data[offset + i]) << (BITS_PER_BYTE * i));
    }
    return value;
}

void appendU8(Bytes& out, uint8_t value) { appendLittleEndian(out, value); }
void appendU16(Bytes& out, uint16_t value) { appendLittleEndian(out, value); }
void appendU32(Bytes& out, uint32_t value) { appendLittleEndian(out, value); }
uint16_t readU16(ByteView data, size_t offset) { return readLittleEndian<uint16_t>(data, offset); }
uint32_t readU32(ByteView data, size_t offset) { return readLittleEndian<uint32_t>(data, offset); }

ClientId readClientId(ByteView data, size_t offset)
{
    ClientId id{};
    std::copy_n(data.begin() + offset, CLIENT_ID_SIZE, id.begin());
    return id;
}

// Builds header + payload. The payload size is checked to fit in 32 bits.
Bytes buildRequest(const ClientId& id, RequestCode code, const Bytes& payload)
{
    if (payload.size() > std::numeric_limits<uint32_t>::max()) {
        throw ProtocolError("payload too large");
    }
    Bytes out;
    out.reserve(REQUEST_HEADER_SIZE + payload.size());
    out.insert(out.end(), id.begin(), id.end());
    appendU8(out, CLIENT_VERSION);
    appendU16(out, static_cast<uint16_t>(code));
    appendU32(out, static_cast<uint32_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

bool isPrintableAscii(char ch)
{
    return ch >= 0x20 && ch < 0x7F;
}

}  // namespace

// ---- Helpers ---------------------------------------------------------------

void appendString(Bytes& out, const std::string& text, size_t fieldSize)
{
    if (text.empty()) {
        throw ProtocolError("string must not be empty");
    }
    if (text.size() >= fieldSize) {  // must leave room for the null terminator
        throw ProtocolError("string longer than " + std::to_string(fieldSize - 1) + " characters");
    }
    if (!std::all_of(text.begin(), text.end(), isPrintableAscii)) {
        throw ProtocolError("string must be printable ASCII");
    }
    out.insert(out.end(), text.begin(), text.end());
    out.insert(out.end(), fieldSize - text.size(), 0);  // terminator + padding
}

std::string decodeString(ByteView field)
{
    const auto terminator = std::find(field.begin(), field.end(), uint8_t{0});
    if (terminator == field.end()) {
        throw ProtocolError("string field is not null terminated");
    }
    std::string text(field.begin(), terminator);
    if (text.empty() || !std::all_of(text.begin(), text.end(), isPrintableAscii)) {
        throw ProtocolError("string field is empty or not printable ASCII");
    }
    return text;
}

// ---- Requests --------------------------------------------------------------

Bytes buildRegisterRequest(const std::string& name)
{
    Bytes payload;
    appendString(payload, name);
    // The server ignores the client id in a registration request.
    return buildRequest(ClientId{}, RequestCode::Register, payload);
}

Bytes buildPublicKeyRequest(const ClientId& id, const std::string& name, ByteView publicKey)
{
    if (publicKey.size() != PUBLIC_KEY_SIZE) {
        throw ProtocolError("public key must be " + std::to_string(PUBLIC_KEY_SIZE) + " bytes");
    }
    Bytes payload;
    appendString(payload, name);
    payload.insert(payload.end(), publicKey.begin(), publicKey.end());
    return buildRequest(id, RequestCode::SendPublicKey, payload);
}

Bytes buildReconnectRequest(const ClientId& id, const std::string& name)
{
    Bytes payload;
    appendString(payload, name);
    return buildRequest(id, RequestCode::Reconnect, payload);
}

Bytes buildFileRequest(const ClientId& id, const FilePacket& packet)
{
    if (packet.totalPackets == 0 || packet.packetNumber == 0 ||
        packet.packetNumber > packet.totalPackets) {
        throw ProtocolError("bad packet numbering");
    }
    Bytes payload;
    payload.reserve(FILE_PAYLOAD_PREFIX_SIZE + packet.content.size());
    appendU32(payload, packet.contentSize);
    appendU32(payload, packet.origFileSize);
    appendU16(payload, packet.packetNumber);
    appendU16(payload, packet.totalPackets);
    appendString(payload, packet.fileName);
    payload.insert(payload.end(), packet.content.begin(), packet.content.end());
    return buildRequest(id, RequestCode::SendFile, payload);
}

Bytes buildCrcRequest(const ClientId& id, RequestCode code, const std::string& fileName)
{
    if (code != RequestCode::CrcOk && code != RequestCode::CrcRetry &&
        code != RequestCode::CrcAbort) {
        throw ProtocolError("not a CRC request code");
    }
    Bytes payload;
    appendString(payload, fileName);
    return buildRequest(id, code, payload);
}

// ---- Responses -------------------------------------------------------------

ResponseHeader parseResponseHeader(ByteView data)
{
    if (data.size() != RESPONSE_HEADER_SIZE) {
        throw ProtocolError("bad response header size");
    }
    constexpr size_t codeOffset = VERSION_SIZE;
    constexpr size_t payloadSizeOffset = codeOffset + CODE_SIZE;
    return ResponseHeader{data[0], readU16(data, codeOffset), readU32(data, payloadSizeOffset)};
}

ClientId parseClientIdPayload(ByteView payload)
{
    if (payload.size() != CLIENT_ID_SIZE) {
        throw ProtocolError("bad client id payload size");
    }
    return readClientId(payload, 0);
}

AesKeyPayload parseAesKeyPayload(ByteView payload)
{
    if (payload.size() <= CLIENT_ID_SIZE) {
        throw ProtocolError("AES key payload too short");
    }
    return AesKeyPayload{readClientId(payload, 0),
                         Bytes(payload.begin() + CLIENT_ID_SIZE, payload.end())};
}

CrcPayload parseCrcPayload(ByteView payload)
{
    if (payload.size() != CRC_PAYLOAD_SIZE) {
        throw ProtocolError("bad CRC payload size");
    }
    constexpr size_t contentSizeOffset = CLIENT_ID_SIZE;
    constexpr size_t fileNameOffset = contentSizeOffset + FILE_SIZE_FIELD_SIZE;
    constexpr size_t cksumOffset = fileNameOffset + NAME_SIZE;
    return CrcPayload{readClientId(payload, 0),
                      readU32(payload, contentSizeOffset),
                      decodeString(payload.subspan(fileNameOffset, NAME_SIZE)),
                      readU32(payload, cksumOffset)};
}

}  // namespace protocol
