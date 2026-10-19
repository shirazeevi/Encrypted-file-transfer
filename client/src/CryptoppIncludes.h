// CryptoppIncludes.h
// Crypto++ headers, found with either installation layout:
//   - vcpkg / packaged installs:      #include <cryptopp/rsa.h>
//   - built from source (course guide, Crypto++ folder added to the
//     include directories):          #include <rsa.h>

#pragma once

// Crypto++ may include <windows.h> itself; the macros in Platform.h must be
// defined before that happens.
#include "Platform.h"

#if __has_include(<cryptopp/cryptlib.h>)
#include <cryptopp/aes.h>
#include <cryptopp/base64.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/osrng.h>
#include <cryptopp/queue.h>
#include <cryptopp/rsa.h>
#elif __has_include(<cryptlib.h>)
#include <aes.h>
#include <base64.h>
#include <filters.h>
#include <modes.h>
#include <osrng.h>
#include <queue.h>
#include <rsa.h>
#else
#error "Crypto++ headers not found - add the Crypto++ folder to the include directories"
#endif
