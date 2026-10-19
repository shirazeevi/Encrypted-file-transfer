// Connection.h
// TCP communication over Winsock, wrapped in RAII classes so sockets and the
// Winsock library are always released, even when an exception is thrown.

#pragma once

#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "Platform.h"

class NetworkError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Initializes Winsock for the lifetime of the object (one per program).
class WinsockSession {
public:
    WinsockSession();
    ~WinsockSession();
    WinsockSession(const WinsockSession&) = delete;
    WinsockSession& operator=(const WinsockSession&) = delete;
};

class TcpConnection {
public:
    // Connects to host:port (IPv4/IPv6 address or host name).
    TcpConnection(const std::string& host, uint16_t port);
    ~TcpConnection();
    TcpConnection(const TcpConnection&) = delete;
    TcpConnection& operator=(const TcpConnection&) = delete;

    void sendAll(std::span<const uint8_t> data);
    // Reads exactly `size` bytes; throws NetworkError on disconnect/timeout.
    std::vector<uint8_t> receiveExact(size_t size);

private:
    SOCKET m_socket = INVALID_SOCKET;
};
