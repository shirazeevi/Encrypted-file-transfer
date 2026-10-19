// Platform.h
// The only place that includes Windows / Winsock headers, so the code builds
// in a brand-new Visual Studio project without any special settings:
//
// - NOMINMAX: <windows.h> otherwise defines min/max macros that break
//   std::min, std::max and std::numeric_limits<T>::max().
// - WIN32_LEAN_AND_MEAN: stops <windows.h> from including the old
//   <winsock.h>, which conflicts with <winsock2.h>.
// - The Winsock library is linked from here, so the project does not need
//   Ws2_32.lib in its linker settings.

#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#pragma comment(lib, "Ws2_32.lib")
