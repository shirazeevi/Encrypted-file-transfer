// Client.cpp
// See Client.h.

#include "Client.h"

#include "Checksum.h"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <limits>
#include <thread>
#include <utility>

using protocol::RequestCode;
using protocol::ResponseCode;

namespace {

// "try again up to 3 times": 1 attempt + 3 retries
constexpr int MAX_RETRIES = 3;
// Pause before each retry, so a short network hiccup does not use up all
// attempts within the same second.
constexpr std::chrono::seconds RETRY_DELAY{1};
// CRC: the file is sent once and re-sent up to 3 times (4th failure = abort)
constexpr int MAX_FILE_RESENDS = 3;

// Encrypted bytes carried by each 828 packet, and the size of file reads.
constexpr size_t PACKET_CONTENT_SIZE = 64 * 1024;
constexpr size_t FILE_READ_CHUNK = 64 * 1024;

// The largest valid response payload is 1603 (279 bytes); 1602/1605 carry
// 16 + 128 bytes. Anything far larger is rejected before it is read.
constexpr uint32_t MAX_RESPONSE_PAYLOAD = 1024;

void log(const std::string& message)
{
    std::cout << "[client] " << message << std::endl;
}

}  // namespace

Client::Client(TransferConfig config, const std::filesystem::path& baseDirectory)
    : m_config(std::move(config)),
      m_meInfoPath(baseDirectory / "me.info"),
      m_privKeyPath(baseDirectory / "priv.key")
{
    // The protocol carries only the file name, as printable ASCII.
    m_fileName = toUtf8(m_config.filePath.filename());
    if (m_fileName.empty() || m_fileName.size() >= protocol::NAME_SIZE ||
        !isPrintableAscii(m_fileName)) {
        throw FatalError("file name '" + m_fileName + "' must be 1-" +
                         std::to_string(protocol::NAME_SIZE - 1) +
                         " printable ASCII characters (rename the file)");
    }
    if (!std::filesystem::is_regular_file(m_config.filePath)) {
        throw FatalError("file to send not found: " + toUtf8(m_config.filePath));
    }
}

// ---- Retry loop ---------------------------------------------------------------

void Client::run()
{
    std::string lastError;
    for (int attempt = 0; attempt <= MAX_RETRIES; ++attempt) {
        if (attempt > 0) {
            std::this_thread::sleep_for(RETRY_DELAY);
            log("retrying (" + std::to_string(attempt) + "/" + std::to_string(MAX_RETRIES) + ")");
        }
        try {
            runSession();
            return;
        } catch (const ServerErrorResponse& e) {
            std::cout << "server responded with an error" << std::endl;
            lastError = e.what();
        } catch (const protocol::ProtocolError& e) {
            std::cout << "server responded with an error" << std::endl;
            lastError = std::string("invalid response: ") + e.what();
        } catch (const encryption::EncryptionError& e) {
            std::cout << "server responded with an error" << std::endl;
            lastError = std::string("encryption failure: ") + e.what();
        } catch (const NetworkError& e) {
            lastError = std::string("network error: ") + e.what();
            log(lastError);
        }
    }
    throw FatalError("giving up after " + std::to_string(MAX_RETRIES + 1) +
                     " attempts. Last error: " + lastError);
}

void Client::runSession()
{
    log("connecting to " + m_config.host + ":" + std::to_string(m_config.port));
    TcpConnection connection(m_config.host, m_config.port);
    log("connected");
    authenticate(connection);
    transferFile(connection);
}

// ---- Registration / reconnect / keys -----------------------------------------

void Client::authenticate(TcpConnection& connection)
{
    // me.info is (re)read on every attempt - a previous attempt may have
    // registered and created it.
    try {
        m_identity = loadIdentity(m_meInfoPath, m_privKeyPath);
    } catch (const IdentityError& e) {
        throw FatalError(std::string(e.what()) +
                         " - fix or delete me.info and priv.key to register again");
    }

    if (m_identity && tryReconnect(connection)) {
        return;
    }
    registerAsNewClient(connection);
    sendPublicKey(connection);
}

bool Client::tryReconnect(TcpConnection& connection)
{
    try {
        m_rsaKey = encryption::RsaPrivateKey::fromBase64(m_identity->privateKeyBase64);
    } catch (const encryption::EncryptionError& e) {
        throw FatalError(std::string("private key in priv.key/me.info is invalid: ") + e.what());
    }
    log("found me.info - reconnecting as '" + m_identity->name + "' (id " +
        clientIdToHex(m_identity->id) + ")");

    const Response response =
        request(connection, protocol::buildReconnectRequest(m_identity->id, m_identity->name));
    if (response.header.code == static_cast<uint16_t>(ResponseCode::ReconnectRejected)) {
        log("reconnect rejected (1606)");
        // If an earlier run registered but was cut off before sending its
        // public key, the server knows our id but has no key: finish that
        // registration instead of failing on the already-taken name.
        if (resumeRegistration(connection)) {
            return true;
        }
        log("registering as a new client");
        m_identity.reset();
        m_rsaKey.reset();
        return false;
    }
    expectCode(response, ResponseCode::ReconnectOk);
    storeAesKey(response);
    log("reconnected (1605), received a new AES key");
    return true;
}

bool Client::resumeRegistration(TcpConnection& connection)
{
    log("trying to complete an interrupted registration");
    const Response response =
        request(connection, protocol::buildPublicKeyRequest(m_identity->id, m_identity->name,
                                                            m_rsaKey->publicKeyDer()));
    if (response.header.code != static_cast<uint16_t>(ResponseCode::AesKey)) {
        return false;  // the server does not know this id
    }
    storeAesKey(response);
    log("registration completed, received AES key (1602)");
    return true;
}

void Client::registerAsNewClient(TcpConnection& connection)
{
    const std::string& name = m_config.clientName;
    log("registering as '" + name + "'");
    const Response response = request(connection, protocol::buildRegisterRequest(name));
    if (response.header.code == static_cast<uint16_t>(ResponseCode::RegisterFailed)) {
        throw ServerErrorResponse("registration failed (1601): the name '" + name +
                                  "' is already registered");
    }
    expectCode(response, ResponseCode::RegisterOk);
    const protocol::ClientId id = protocol::parseClientIdPayload(response.payload);

    log("registered (1600), client id " + clientIdToHex(id) + " - generating RSA keys");
    m_rsaKey = encryption::RsaPrivateKey::generate();
    m_identity = ClientIdentity{name, id, m_rsaKey->toBase64()};
    try {
        saveIdentity(*m_identity, m_meInfoPath, m_privKeyPath);
    } catch (const IdentityError& e) {
        throw FatalError(e.what());
    }
    log("saved me.info and priv.key");
}

void Client::sendPublicKey(TcpConnection& connection)
{
    log("sending public key");
    const Response response =
        request(connection, protocol::buildPublicKeyRequest(m_identity->id, m_identity->name,
                                                            m_rsaKey->publicKeyDer()));
    expectCode(response, ResponseCode::AesKey);
    storeAesKey(response);
    log("received encrypted AES key (1602) and decrypted it");
}

void Client::storeAesKey(const Response& response)
{
    const protocol::AesKeyPayload payload = protocol::parseAesKeyPayload(response.payload);
    expectOurClientId(payload.clientId);
    m_aesKey = m_rsaKey->decrypt(payload.encryptedKey);
    if (m_aesKey.size() != encryption::AES_KEY_SIZE) {
        throw protocol::ProtocolError("AES key has wrong size");
    }
}

// ---- File transfer -------------------------------------------------------------

void Client::transferFile(TcpConnection& connection)
{
    for (int send = 0; send <= MAX_FILE_RESENDS; ++send) {
        log("sending '" + m_fileName + "'" +
            (send == 0 ? "" : " again (" + std::to_string(send) + "/" +
                                  std::to_string(MAX_FILE_RESENDS) + ")"));
        const uint32_t localCrc = sendFilePackets(connection);
        const uint32_t serverCrc = receiveServerCrc(connection);
        log("CRC: local " + std::to_string(localCrc) + ", server " + std::to_string(serverCrc));

        if (localCrc == serverCrc) {
            connection.sendAll(
                protocol::buildCrcRequest(m_identity->id, RequestCode::CrcOk, m_fileName));
            expectAck(connection);
            log("CRC verified (900) - file transferred successfully");
            return;
        }
        if (send < MAX_FILE_RESENDS) {
            log("CRC mismatch - asking to re-send (901)");
            connection.sendAll(
                protocol::buildCrcRequest(m_identity->id, RequestCode::CrcRetry, m_fileName));
        }
    }
    log("CRC mismatch for the 4th time - aborting (902)");
    connection.sendAll(protocol::buildCrcRequest(m_identity->id, RequestCode::CrcAbort, m_fileName));
    expectAck(connection);
    throw FatalError("the file could not be transferred: CRC mismatch " +
                     std::to_string(MAX_FILE_RESENDS + 1) + " times");
}

uint32_t Client::sendFilePackets(TcpConnection& connection)
{
    std::ifstream file(m_config.filePath, std::ios::binary);
    if (!file) {
        throw FatalError("cannot open " + toUtf8(m_config.filePath));
    }
    const uint64_t fileSize = std::filesystem::file_size(m_config.filePath);
    const uint64_t encryptedSize = encryption::aesEncryptedSize(fileSize);
    const uint64_t totalPackets = (encryptedSize + PACKET_CONTENT_SIZE - 1) / PACKET_CONTENT_SIZE;
    if (encryptedSize > std::numeric_limits<uint32_t>::max() ||
        totalPackets > std::numeric_limits<uint16_t>::max()) {
        throw FatalError("file is too large for the protocol (max ~4 GB)");
    }

    protocol::FilePacket packet{static_cast<uint32_t>(encryptedSize),
                                static_cast<uint32_t>(fileSize), 0,
                                static_cast<uint16_t>(totalPackets), m_fileName, {}};
    encryption::AesStreamEncryptor encryptor(m_aesKey);
    Cksum cksum;
    encryption::Bytes pending;  // encrypted bytes not yet sent

    auto sendPacket = [&](size_t size) {
        ++packet.packetNumber;
        packet.content = encryption::ByteView(pending.data(), size);
        connection.sendAll(protocol::buildFileRequest(m_identity->id, packet));
        pending.erase(pending.begin(), pending.begin() + static_cast<std::ptrdiff_t>(size));
    };

    std::vector<uint8_t> buffer(FILE_READ_CHUNK);
    uint64_t bytesRead = 0;
    while (file) {
        file.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        const auto count = static_cast<size_t>(file.gcount());
        if (count == 0) {
            break;
        }
        bytesRead += count;
        const encryption::ByteView chunk(buffer.data(), count);
        cksum.update(chunk);
        const encryption::Bytes encrypted = encryptor.update(chunk);
        pending.insert(pending.end(), encrypted.begin(), encrypted.end());
        while (pending.size() >= PACKET_CONTENT_SIZE) {
            sendPacket(PACKET_CONTENT_SIZE);
        }
    }
    if (file.bad() || bytesRead != fileSize) {
        throw FatalError("error reading the file (was it changed while sending?)");
    }
    const encryption::Bytes last = encryptor.finish();
    pending.insert(pending.end(), last.begin(), last.end());
    while (!pending.empty()) {
        sendPacket(std::min(pending.size(), PACKET_CONTENT_SIZE));
    }
    log("sent " + std::to_string(fileSize) + " bytes (" + std::to_string(encryptedSize) +
        " encrypted) in " + std::to_string(packet.packetNumber) + " packet(s)");
    return cksum.value();
}

uint32_t Client::receiveServerCrc(TcpConnection& connection)
{
    const Response response = receiveResponse(connection);
    expectCode(response, ResponseCode::FileCrc);
    const protocol::CrcPayload crc = protocol::parseCrcPayload(response.payload);
    expectOurClientId(crc.clientId);
    if (crc.fileName != m_fileName) {
        throw protocol::ProtocolError("CRC response is for another file");
    }
    return crc.cksum;
}

void Client::expectAck(TcpConnection& connection)
{
    const Response response = receiveResponse(connection);
    expectCode(response, ResponseCode::Ack);
    expectOurClientId(protocol::parseClientIdPayload(response.payload));
}

// ---- Low-level request / response ----------------------------------------------

Client::Response Client::request(TcpConnection& connection, const protocol::Bytes& message)
{
    connection.sendAll(message);
    return receiveResponse(connection);
}

Client::Response Client::receiveResponse(TcpConnection& connection)
{
    const protocol::ResponseHeader header =
        protocol::parseResponseHeader(connection.receiveExact(protocol::RESPONSE_HEADER_SIZE));
    // Check the size BEFORE reading, so a bad header cannot exhaust memory.
    if (header.payloadSize > MAX_RESPONSE_PAYLOAD) {
        throw protocol::ProtocolError("response payload too large (" +
                                      std::to_string(header.payloadSize) + " bytes)");
    }
    return Response{header, connection.receiveExact(header.payloadSize)};
}

void Client::expectCode(const Response& response, ResponseCode expected)
{
    const uint16_t code = response.header.code;
    if (code == static_cast<uint16_t>(ResponseCode::GeneralError)) {
        throw ServerErrorResponse("the server reported a general error (1607)");
    }
    if (code != static_cast<uint16_t>(expected)) {
        throw ServerErrorResponse("unexpected response " + std::to_string(code) + " (expected " +
                                  std::to_string(static_cast<uint16_t>(expected)) + ")");
    }
}

void Client::expectOurClientId(const protocol::ClientId& id) const
{
    if (id != m_identity->id) {
        throw protocol::ProtocolError("response carries another client's id");
    }
}
