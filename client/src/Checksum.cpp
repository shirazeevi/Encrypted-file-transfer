// Checksum.cpp
// See Checksum.h. The CRC table is generated at compile time instead of being
// hard-coded, which avoids 256 magic numbers.

#include "Checksum.h"

#include <array>

namespace {

constexpr uint32_t CRC_POLYNOMIAL = 0x04C11DB7;
constexpr uint32_t TOP_BIT = 0x80000000;
constexpr int TOP_BYTE_SHIFT = 24;
constexpr int BITS_PER_BYTE = 8;
constexpr uint64_t BYTE_MASK = 0xFF;
constexpr size_t TABLE_SIZE = 256;

constexpr std::array<uint32_t, TABLE_SIZE> buildTable()
{
    std::array<uint32_t, TABLE_SIZE> table{};
    for (uint32_t index = 0; index < TABLE_SIZE; ++index) {
        uint32_t crc = index << TOP_BYTE_SHIFT;
        for (int bit = 0; bit < BITS_PER_BYTE; ++bit) {
            crc = (crc & TOP_BIT) ? (crc << 1) ^ CRC_POLYNOMIAL : crc << 1;
        }
        table[index] = crc;
    }
    return table;
}

constexpr auto CRC_TABLE = buildTable();

// Sanity check against the first entries of the course's table.
static_assert(CRC_TABLE[1] == 0x04c11db7 && CRC_TABLE[255] == 0xb1f740b4);

uint32_t step(uint32_t crc, uint8_t byte)
{
    return (crc << BITS_PER_BYTE) ^ CRC_TABLE[(crc >> TOP_BYTE_SHIFT) ^ byte];
}

}  // namespace

void Cksum::update(std::span<const uint8_t> data)
{
    for (const uint8_t byte : data) {
        m_crc = step(m_crc, byte);
    }
    m_length += data.size();
}

uint32_t Cksum::value() const
{
    uint32_t crc = m_crc;
    for (uint64_t length = m_length; length != 0; length >>= BITS_PER_BYTE) {
        crc = step(crc, static_cast<uint8_t>(length & BYTE_MASK));
    }
    return ~crc;
}

uint32_t cksum(std::span<const uint8_t> data)
{
    Cksum calculator;
    calculator.update(data);
    return calculator.value();
}
