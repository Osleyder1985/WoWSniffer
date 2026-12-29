#include "wowsniffer/pkt_writer.hpp"

#include <bit>
#include <cstddef>
#include <limits>
#include <ostream>
#include <stdexcept>
#include <type_traits>

namespace wowsniffer {
namespace {

template <typename T>
void write_little_endian(std::ostream& output, T value) {
    static_assert(std::is_integral_v<T>);
    using U = std::make_unsigned_t<T>;
    const U bits = static_cast<U>(value);
    for (std::size_t i = 0; i < sizeof(T); ++i)
        output.put(static_cast<char>((bits >> (i * 8U)) & U{0xFF}));
}

void write_double_le(std::ostream& output, double value) {
    static_assert(sizeof(double) == sizeof(std::uint64_t));
    write_little_endian(output, std::bit_cast<std::uint64_t>(value));
}

} // namespace

void write_pkt31_header(std::ostream& output, const Pkt31Header& header) {
    output.write("PKT", 3);
    write_little_endian<std::uint16_t>(output, 0x0301);
    output.put(static_cast<char>(header.sniffer_id));
    write_little_endian(output, header.client_build);
    output.write(header.locale.data(), static_cast<std::streamsize>(header.locale.size()));
    output.write(reinterpret_cast<const char*>(header.session_key.data()),
                 static_cast<std::streamsize>(header.session_key.size()));
    write_little_endian(output, header.start_time_unix);
    write_little_endian(output, header.start_tick_count);

    // Ymir optional header: uint16 sniffer version 1.3 + int32 UTC offset.
    write_little_endian<std::int32_t>(output, 6);
    write_little_endian<std::uint16_t>(output, 0x0103);
    write_little_endian(output, header.utc_offset_seconds);
}

void write_pkt31_record(std::ostream& output, const Pkt31Record& record) {
    constexpr auto max_payload =
        static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max() - 4);
    if (record.payload.size() > max_payload)
        throw std::length_error("PKT record payload is too large");

    write_little_endian(output, static_cast<std::uint32_t>(record.direction));
    write_little_endian(output, record.connection_index);
    write_little_endian(output, record.tick_count);
    write_little_endian<std::int32_t>(output, 9);
    write_little_endian(output, static_cast<std::int32_t>(record.payload.size() + 4));
    write_double_le(output, record.unix_time_milliseconds);
    output.put('\0'); // Ymir comment length
    write_little_endian(output, record.opcode);
    if (!record.payload.empty()) {
        output.write(reinterpret_cast<const char*>(record.payload.data()),
                     static_cast<std::streamsize>(record.payload.size()));
    }
}

} // namespace wowsniffer
