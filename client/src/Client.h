// Client.h
// The client's fixed sequence of operations (batch mode, no user input):
//
//   1. connect to the server
//   2. me.info exists ? reconnect (827) : register (825) + send public key (826)
//      (a rejected reconnect - 1606 - falls back to registering as new)
//   3. decrypt the AES key with our RSA private key
//   4. send the file encrypted with AES (828, in packets)
//   5. compare the server's CRC with ours: 900 if equal, otherwise 901 and
//      re-send (up to 3 times), then 902 and give up
//
// Error policy (as required): when the server responds with an error the
// client prints "server responded with an error" and tries again, up to 3
// more times; after that it stops with a detailed fatal error.

#pragma once

#include "Config.h"
#include "Connection.h"
#include "Encryption.h"
#include "Identity.h"
#include "Protocol.h"

#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>

// An error that retrying cannot fix (bad configuration, CRC failed 4 times...).
class FatalError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// The server answered with an error code or an unexpected response.
class ServerErrorResponse : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class Client {
public:
    // baseDirectory holds me.info and priv.key (the executable's directory).
    Client(TransferConfig config, const std::filesystem::path& baseDirectory);

    // Runs the whole sequence with retries. Throws FatalError on failure.
    void run();

private:
    struct Response {
        protocol::ResponseHeader header;
        protocol::Bytes payload;
    };

    void runSession();
    void authenticate(TcpConnection& connection);
    bool tryReconnect(TcpConnection& connection);
    bool resumeRegistration(TcpConnection& connection);
    void registerAsNewClient(TcpConnection& connection);
    void sendPublicKey(TcpConnection& connection);
    void storeAesKey(const Response& response);

    void transferFile(TcpConnection& connection);
    uint32_t sendFilePackets(TcpConnection& connection);
    uint32_t receiveServerCrc(TcpConnection& connection);
    void expectAck(TcpConnection& connection);

    Response request(TcpConnection& connection, const protocol::Bytes& message);
    Response receiveResponse(TcpConnection& connection);
    static void expectCode(const Response& response, protocol::ResponseCode expected);
    void expectOurClientId(const protocol::ClientId& id) const;

    TransferConfig m_config;
    std::filesystem::path m_meInfoPath;
    std::filesystem::path m_privKeyPath;
    std::string m_fileName;  // name sent to the server (no directories)

    std::optional<ClientIdentity> m_identity;
    std::optional<encryption::RsaPrivateKey> m_rsaKey;
    encryption::Bytes m_aesKey;
};
