// main.cpp
// Encrypted file transfer client - entry point (batch mode, no user input).
//
// Usage:  client.exe [file-to-send]
// Reads transfer.json from the executable's directory (or, as a fallback,
// the current directory) and me.info / priv.key from the executable's
// directory. The file to send comes from transfer.json's "file" field or, if
// absent, from the command line.

#include "Client.h"
#include "Config.h"
#include "Connection.h"

#include <exception>
#include <iostream>

#include "Platform.h"

namespace {

constexpr int EXIT_OK = 0;
constexpr int EXIT_FATAL = 1;

}  // namespace

int wmain(int argc, wchar_t* argv[])
{
    // Print UTF-8 correctly (paths may contain non-English characters).
    SetConsoleOutputCP(CP_UTF8);

    try {
        const WinsockSession winsock;
        const std::filesystem::path baseDirectory = executableDirectory();
        const std::filesystem::path configFile = findTransferConfig(baseDirectory);
        TransferConfig config = loadTransferConfig(configFile);

        if (config.filePath.empty()) {
            if (argc < 2) {
                throw FatalError("no file to send: add \"file\" to transfer.json or pass it "
                                 "as a command-line argument");
            }
            config.filePath = argv[1];
        }
        if (config.filePath.is_relative()) {
            config.filePath = configFile.parent_path() / config.filePath;
        }

        Client client(std::move(config), baseDirectory);
        client.run();
        return EXIT_OK;
    } catch (const std::exception& e) {
        std::cerr << "Fatal: " << e.what() << std::endl;
    } catch (...) {
        std::cerr << "Fatal: unknown error" << std::endl;
    }
    return EXIT_FATAL;
}
