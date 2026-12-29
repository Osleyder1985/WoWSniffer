#include "wowsniffer/aes256_gcm.hpp"

#include <limits>
#include <new>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#endif

namespace wowsniffer {

bool Aes256Gcm::decrypt(const Key& key, const Nonce& nonce,
                        std::span<const std::uint8_t> ciphertext,
                        std::span<const std::uint8_t> tag,
                        std::span<const std::uint8_t> associated_data,
                        std::vector<std::uint8_t>& plaintext) {
    plaintext.clear();
#ifdef _WIN32
    if (tag.size() < min_tag_size || tag.size() > tag_size ||\n        ciphertext.size() > std::numeric_limits<ULONG>::max() ||
        associated_data.size() > std::numeric_limits<ULONG>::max())
        return false;

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_KEY_HANDLE crypto_key = nullptr;
    PUCHAR key_object = nullptr;
    DWORD key_object_size = 0;
    DWORD returned = 0;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (status < 0)
        return false;

    status = BCryptSetProperty(
        algorithm, BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
        sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (status >= 0)
        status = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&key_object_size),
            sizeof(key_object_size), &returned, 0);
    if (status >= 0) {
        key_object = new (std::nothrow) UCHAR[key_object_size];
        if (!key_object)
            status = static_cast<NTSTATUS>(0xC0000017L);
    }
    if (status >= 0)
        status = BCryptGenerateSymmetricKey(
            algorithm, &crypto_key, key_object, key_object_size,
            const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0);

    std::vector<std::uint8_t> output(ciphertext.size());
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = const_cast<PUCHAR>(nonce.data());
    auth.cbNonce = static_cast<ULONG>(nonce.size());
    auth.pbTag = const_cast<PUCHAR>(tag.data());
    auth.cbTag = static_cast<ULONG>(tag.size());
    auth.pbAuthData = associated_data.empty()
        ? nullptr : const_cast<PUCHAR>(associated_data.data());
    auth.cbAuthData = static_cast<ULONG>(associated_data.size());

    ULONG written = 0;
    if (status >= 0)
        status = BCryptDecrypt(crypto_key,
            ciphertext.empty() ? nullptr : const_cast<PUCHAR>(ciphertext.data()),
            static_cast<ULONG>(ciphertext.size()), &auth, nullptr, 0,
            output.empty() ? nullptr : output.data(),
            static_cast<ULONG>(output.size()), &written, 0);

    if (crypto_key)
        BCryptDestroyKey(crypto_key);
    if (key_object) {
        SecureZeroMemory(key_object, key_object_size);
        delete[] key_object;
    }
    BCryptCloseAlgorithmProvider(algorithm, 0);

    if (status < 0 || written != output.size()) {
        if (!output.empty())
            SecureZeroMemory(output.data(), output.size());
        return false;
    }
    plaintext = std::move(output);
    return true;
#else
    (void)key;
    (void)nonce;
    (void)ciphertext;
    (void)tag;
    (void)associated_data;
    return false;
#endif
}

} // namespace wowsniffer
