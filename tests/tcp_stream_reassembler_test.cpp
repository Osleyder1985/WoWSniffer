#include "wowsniffer/tcp_stream_reassembler.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <string>

namespace {
bool check(bool condition, const char* expression, int line) {
    if (condition) return true;
    std::cerr << "Check failed at line " << line << ": " << expression << '\n';
    return false;
}
}
#define CHECK(x) do { if (!check((x), #x, __LINE__)) return 1; } while (false)

int main() {
    using wowsniffer::TcpStreamReassembler;
    {
        TcpStreamReassembler stream(100);
        const std::array<std::uint8_t, 3> later{'d','e','f'};
        const std::array<std::uint8_t, 3> first{'a','b','c'};
        CHECK(stream.push(103, later).empty());
        CHECK(stream.pending_bytes() == 3);
        const auto result = stream.push(100, first);
        CHECK(std::string(result.begin(), result.end()) == "abcdef");
        CHECK(stream.next_sequence() == 106);
        CHECK(stream.pending_bytes() == 0);
    }
    {
        TcpStreamReassembler stream(10);
        const std::array<std::uint8_t, 4> data{'a','b','c','d'};
        const auto first = stream.push(10, data);
        CHECK(std::string(first.begin(), first.end()) == "abcd");
        const auto duplicate = stream.push(10, data);
        CHECK(duplicate.empty());
    }
    {
        TcpStreamReassembler stream(0xFFFFFFFEU);
        const std::array<std::uint8_t, 4> data{'w','x','y','z'};
        const auto result = stream.push(0xFFFFFFFEU, data);
        CHECK(std::string(result.begin(), result.end()) == "wxyz");
        CHECK(stream.next_sequence() == 2U);
    }
    {
        TcpStreamReassembler stream(50);
        const std::array<std::uint8_t, 3> overlap{'c','d','e'};
        const std::array<std::uint8_t, 3> prefix{'a','b','c'};
        CHECK(stream.push(52, overlap).empty());
        const auto result = stream.push(50, prefix);
        CHECK(std::string(result.begin(), result.end()) == "abcde");
    }
    {
        TcpStreamReassembler stream(100, 4);
        const std::array<std::uint8_t, 4> too_far{'x','x','x','x'};
        CHECK(stream.push(105, too_far).empty());
        CHECK(stream.pending_bytes() == 0);
    }
    {
        TcpStreamReassembler stream(100);
        const std::array<std::uint8_t, 2> after_gap{'c','d'};
        const std::array<std::uint8_t, 1> before_gap{'a'};
        CHECK(stream.push(102, after_gap).empty());
        const auto prefix = stream.push(100, before_gap);
        CHECK(std::string(prefix.begin(), prefix.end()) == "a");
        CHECK(stream.pending_bytes() == 2);
        CHECK(stream.next_sequence() == 101);
    }
    {
        TcpStreamReassembler stream(200);
        const std::array<std::uint8_t, 3> tail{'d','e','f'};
        const std::array<std::uint8_t, 2> head{'a','b'};
        const std::array<std::uint8_t, 1> gap{'c'};
        CHECK(stream.push(203, tail).empty());
        const auto prefix = stream.push(200, head);
        CHECK(std::string(prefix.begin(), prefix.end()) == "ab");
        CHECK(stream.pending_bytes() == 3);
        const auto completed = stream.push(202, gap);
        CHECK(std::string(completed.begin(), completed.end()) == "cdef");
        CHECK(stream.pending_bytes() == 0);
        CHECK(stream.next_sequence() == 206);
    }
    return 0;
}
#undef CHECK
