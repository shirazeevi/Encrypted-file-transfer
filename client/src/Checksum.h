// Checksum.h
// POSIX cksum (CRC-32, polynomial 0x04C11DB7) - identical to the Linux `cksum`
// command. Based on the course reference implementation (unit 7), extended to
// process data incrementally so a large file never has to be fully in memory.

#pragma once

#include <cstdint>
#include <span>

class Cksum {
public:
    // Feeds the next chunk of data.
    void update(std::span<const uint8_t> data);

    // Final checksum of all data fed so far (does not modify the state).
    uint32_t value() const;

private:
    uint32_t m_crc = 0;
    uint64_t m_length = 0;
};

// cksum of a complete buffer.
uint32_t cksum(std::span<const uint8_t> data);
