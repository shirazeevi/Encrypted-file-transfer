// Connection.cpp
// See Connection.h.

#include "Connection.h"

#include <algorithm>
#include <memory>

namespace {

constexpr BYTE WINSOCK_MAJOR = 2;
constexpr BYTE WINSOCK_MINOR = 2;
// A server that does not answer within this time is treated as an error,
// so the client never hangs forever.
constexpr DWORD SOCKET_TIMEOUT_MS = 30000;
// send()/recv() take an int length; transfer large buffers in pieces.
constexpr size_t MAX_IO_CHUNK = 1 << 20;

std::string errorText(const std::string& what, int error)
{
    return what + " (Winsock error " + std::to_string(error) + ")";
}

std::string lastErrorText(const std::string& what)
{
    return errorText(what, WSAGetLastError());
}

// Closes an addrinfo list when it goes out of scope.
struct AddrInfoDeleter {
    void operator()(addrinfo* info) const { freeaddrinfo(info); }
};

}  // namespace

WinsockSession::WinsockSession()
{
    WSADATA data{};
    if (const int result = WSAStartup(MAKEWORD(WINSOCK_MAJOR, WINSOCK_MINOR), &data); result != 0) {
        throw NetworkError("WSAStartup failed (error " + std::to_string(result) + ")");
    }
}

WinsockSession::~WinsockSession()
{
    WSACleanup();
}

TcpConnection::TcpConnection(const std::string& host, uint16_t port)
{
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo* rawResult = nullptr;
    const std::string service = std::to_string(port);
    if (getaddrinfo(host.c_str(), service.c_str(), &hints, &rawResult) != 0) {
        throw NetworkError(lastErrorText("cannot resolve server address '" + host + "'"));
    }
    const std::unique_ptr<addrinfo, AddrInfoDeleter> result(rawResult);

    int lastError = 0;  // saved before closesocket(), which resets it
    for (const addrinfo* address = result.get(); address != nullptr; address = address->ai_next) {
        m_socket = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
        if (m_socket == INVALID_SOCKET) {
            lastError = WSAGetLastError();
            continue;
        }
        if (connect(m_socket, address->ai_addr, static_cast<int>(address->ai_addrlen)) == 0) {
            const DWORD timeout = SOCKET_TIMEOUT_MS;
            setsockopt(m_socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
                       sizeof(timeout));
            setsockopt(m_socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout),
                       sizeof(timeout));
            return;
        }
        lastError = WSAGetLastError();
        closesocket(m_socket);
        m_socket = INVALID_SOCKET;
    }
    throw NetworkError(errorText("cannot connect to " + host + ":" + service, lastError));
}

TcpConnection::~TcpConnection()
{
    if (m_socket != INVALID_SOCKET) {
        shutdown(m_socket, SD_BOTH);
        closesocket(m_socket);
    }
}

void TcpConnection::sendAll(std::span<const uint8_t> data)
{
    while (!data.empty()) {
        const int chunk = static_cast<int>(std::min(data.size(), MAX_IO_CHUNK));
        const int sent = send(m_socket, reinterpret_cast<const char*>(data.data()), chunk, 0);
        if (sent == SOCKET_ERROR || sent <= 0) {
            throw NetworkError(lastErrorText("send failed"));
        }
        data = data.subspan(static_cast<size_t>(sent));
    }
}

std::vector<uint8_t> TcpConnection::receiveExact(size_t size)
{
    std::vector<uint8_t> buffer(size);
    size_t received = 0;
    while (received < size) {
        const int chunk = static_cast<int>(std::min(size - received, MAX_IO_CHUNK));
        const int count = recv(m_socket, reinterpret_cast<char*>(buffer.data() + received), chunk, 0);
        if (count == 0) {
            throw NetworkError("server closed the connection");
        }
        if (count == SOCKET_ERROR) {
            throw NetworkError(lastErrorText("receive failed"));
        }
        received += static_cast<size_t>(count);
    }
    return buffer;
}
