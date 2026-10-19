// Config.h
// Client configuration: transfer.json, plus file-system helpers.
//
// transfer.json (next to client.exe):
//   {
//     "server": {
//       "ip": "127.0.0.1",
//       "port": 1265,
//       "client": "MyComputer",
//       "file": "data.bin"        <- optional, see below
//     }
//   }
// The assignment's example has no field for the file to send, so it is taken
// from an optional "file" field (also accepted: "file_path", "filepath",
// "filename", "file_name", "path"; inside "server" or at the top level) or,
// if absent, from the first command-line argument. Relative paths are
// resolved against the directory of transfer.json.

#pragma once

#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>

constexpr size_t MAX_CLIENT_NAME_LENGTH = 100;
constexpr const char* TRANSFER_CONFIG_NAME = "transfer.json";

class ConfigError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct TransferConfig {
    std::string host;
    uint16_t port = 0;
    std::string clientName;
    std::filesystem::path filePath;  // empty if not given in the JSON
};

// Parses and validates the JSON text (throws ConfigError).
TransferConfig parseTransferConfig(std::string_view jsonText);

// Locates transfer.json: next to the executable (as required) or, as a
// fallback, in the current working directory (e.g. when run from Visual
// Studio). Throws ConfigError if neither exists.
std::filesystem::path findTransferConfig(const std::filesystem::path& executableDir);

// Reads and parses a transfer.json file (throws ConfigError).
TransferConfig loadTransferConfig(const std::filesystem::path& file);

// Directory containing client.exe (where transfer.json / me.info live).
std::filesystem::path executableDirectory();

// Reads a whole text file, refusing files larger than maxSize.
std::string readTextFile(const std::filesystem::path& file, size_t maxSize);

// Path as UTF-8 text, safe for printing paths with non-English characters.
std::string toUtf8(const std::filesystem::path& path);

// True if every character is printable ASCII (what the protocol allows).
bool isPrintableAscii(std::string_view text);
