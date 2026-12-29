#include "wowsniffer/trinitycore_v2_key_derivation.hpp"

#include <algorithm>
#include <array>
#include <new>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#endif

namespace wowsniffer {
namespace {

// Public TrinityCore WorldSocket::EncryptionKeySeed reference constant.
constexpr std::array<std::uint8_t, 32> encryption_key_seed{
    0x71,0xC9,0xED,0x5A,0xA7,0x0E,0x4D,0xFF,
    0x4C,0x36,0xA6,0x5A,0x3E,0x46,0x8A,0x4A,
    0x5D,0xA1,0x48,0xC8,0x30,0x47,0x4A,0xDE,
    0xF6,0x0D,0x6C,0xBE,0x6F,0xE4,0x55,0x73};

#ifdef _WIN32
struct BCryptCleanup {
    BCRYPT_ALG_HANDLE algorithm{};
    BCRYPT_HASH_HANDLE hash{};
    PUCHAR object{};
    DWORD object_size{};

    ~BCryptCleanup() {
        if (hash) BCryptDestroyHash(hash);
        if (object) {
            SecureZeroMemory(object, object_size);
            delete[] object;
        }
        if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    }
};
#endif

} // namespace

bool TrinityCoreV2KeyDerivation::derive(
    const SessionKey& session_key,
    const Challenge& local_challenge,
    const Challenge& server_challenge,
    Aes256Gcm::Key& packet_key) noexcept {
    packet_key.fill(0);
#ifdef _WIN32
    BCryptCleanup cleanup;
    DWORD returned = 0;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &cleanup.algorithm, BCRYPT_SHA512_ALGORITHM, nullptr,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status < 0)
        return false;

    status = BCryptGetProperty(cleanup.algorithm, BCRYPT_OBJECT_LENGTH,
        reinterpret_cast<PUCHAR>(&cleanup.object_size),
        sizeof(cleanup.object_size), &returned, 0);
    if (status < 0)
        return false;

    cleanup.object = new (std::nothrow) UCHAR[cleanup.object_size];
    if (!cleanup.object)
        return false;

    status = BCryptCreateHash(cleanup.algorithm, &cleanup.hash,
        cleanup.object, cleanup.object_size,
        const_cast<PUCHAR>(session_key.data()),
        static_cast<ULONG>(session_key.size()), 0);
    if (status < 0)
        return false;

    status = BCryptHashData(cleanup.hash,
        const_cast<PUCHAR>(local_challenge.data()),
        static_cast<ULONG>(local_challenge.size()), 0);
    if (status >= 0)
        status = BCryptHashData(cleanup.hash,
            const_cast<PUCHAR>(server_challenge.data()),
            static_cast<ULONG>(server_challenge.size()), 0);
    if (status >= 0)
        status = BCryptHashData(cleanup.hash,
            const_cast<PUCHAR>(encryption_key_seed.data()),
            static_cast<ULONG>(encryption_key_seed.size()), 0);
    if (status < 0)
        return false;

    std::array<std::uint8_t, 64> digest{};
    status = BCryptFinishHash(cleanup.hash, digest.data(),
        static_cast<ULONG>(digest.size()), 0);
    if (status < 0) {
        SecureZeroMemory(digest.data(), digest.size());
        return false;
    }

    std::copy_n(digest.begin(), packet_key.size(), packet_key.begin());
    SecureZeroMemory(digest.data(), digest.size());
    return true;
#else
    (void)session_key;
    (void)local_challenge;
    (void)server_challenge;
    return false;
#endif
}

} // namespace wowsniffer
