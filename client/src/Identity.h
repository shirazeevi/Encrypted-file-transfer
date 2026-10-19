// Identity.h
// The client's persistent identity, kept next to client.exe:
//
//   me.info   line 1: user name
//             line 2: client id (UUID) as 32 hex characters
//             line 3: RSA private key, Base64
//   priv.key  the same RSA private key, Base64
//
// The assignment asks for the private key in both files. On reconnect the key
// is read from priv.key (falling back to me.info if priv.key is missing).

#pragma once

#include "Protocol.h"

#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>

class IdentityError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct ClientIdentity {
    std::string name;
    protocol::ClientId id{};
    std::string privateKeyBase64;
};

// Returns std::nullopt if me.info does not exist (= not registered yet).
// Throws IdentityError if the files exist but are malformed.
std::optional<ClientIdentity> loadIdentity(const std::filesystem::path& meInfo,
                                           const std::filesystem::path& privKey);

// Writes me.info and priv.key (each via a temporary file + rename, so a
// crash never leaves a half-written file).
void saveIdentity(const ClientIdentity& identity, const std::filesystem::path& meInfo,
                  const std::filesystem::path& privKey);

std::string clientIdToHex(const protocol::ClientId& id);
protocol::ClientId clientIdFromHex(const std::string& hex);  // throws IdentityError
