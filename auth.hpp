#pragma once
// Auth: password hashing (PBKDF2 via OpenSSL) and JWT (HS256)
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <string>
#include <vector>
#include <sstream>
#include <stdexcept>

namespace auth {

inline std::string to_hex(const unsigned char* data, size_t len) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(hex[data[i] >> 4]);
        out.push_back(hex[data[i] & 0x0F]);
    }
    return out;
}

inline std::string sha1_hex(const std::string& s) {
    unsigned char md[SHA_DIGEST_LENGTH];
    SHA1(reinterpret_cast<const unsigned char*>(s.data()), s.size(), md);
    return to_hex(md, SHA_DIGEST_LENGTH);
}

inline std::string gen_salt() {
    unsigned char buf[16];
    if (RAND_bytes(buf, sizeof(buf)) != 1) throw std::runtime_error("RAND_bytes failed");
    return to_hex(buf, sizeof(buf));
}

// PBKDF2-SHA256, 120k iterations -> hex hash
inline std::string pbkdf2(const std::string& password, const std::string& saltHex) {
    unsigned char key[32];
    PKCS5_PBKDF2_HMAC(password.c_str(), (int)password.size(),
                      reinterpret_cast<const unsigned char*>(saltHex.data()),
                      (int)saltHex.size(), 120000, EVP_sha256(), sizeof(key), key);
    return to_hex(key, sizeof(key));
}

inline std::string hash_password(const std::string& password, const std::string& saltHex) {
    return pbkdf2(password, saltHex);
}

inline bool verify_password(const std::string& password,
                            const std::string& saltHex,
                            const std::string& expectedHash) {
    // constant-time-ish compare
    std::string actual = hash_password(password, saltHex);
    if (actual.size() != expectedHash.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < actual.size(); ++i) diff |= actual[i] ^ expectedHash[i];
    return diff == 0;
}

// ---------- JWT (HS256, hand-rolled so no extra dependency) ----------
inline std::string b64url(const unsigned char* data, size_t len) {
    static const char* tab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    int val = 0, valb = -6;
    for (size_t i = 0; i < len; ++i) {
        val = (val << 8) + data[i];
        valb += 8;
        while (valb >= 0) { out.push_back(tab[(val >> valb) & 0x3F]); valb -= 6; }
    }
    if (valb > -6) out.push_back(tab[((val << 8) >> (valb + 8)) & 0x3F]);
    return out;
}

inline std::string b64url_decode(const std::string& in) {
    std::vector<int> T(256, -1);
    const char* tab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (int i = 0; i < 64; ++i) T[(unsigned char)tab[i]] = i;
    std::string out;
    int val = 0, valb = -8;
    for (unsigned char c : in) {
        if (T[c] == -1) break;
        val = (val << 6) + T[c];
        valb += 6;
        if (valb >= 0) { out.push_back((char)((val >> valb) & 0xFF)); valb -= 8; }
    }
    return out;
}

inline std::string jwt_sign(const std::string& payload, const std::string& secret, long ttlSeconds = 86400) {
    long exp = (long)time(nullptr) + ttlSeconds;
    std::string header = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    std::string pl = "{\"sub\":\"" + payload + "\",\"exp\":" + std::to_string(exp) + "}";
    std::string h64 = b64url((const unsigned char*)header.data(), header.size());
    std::string p64 = b64url((const unsigned char*)pl.data(), pl.size());
    std::string signing = h64 + "." + p64;
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdLen = 0;
    HMAC(EVP_sha256(), secret.data(), (int)secret.size(),
         (const unsigned char*)signing.data(), signing.size(), md, &mdLen);
    return signing + "." + b64url(md, mdLen);
}

// Returns payload ("sub" value) or throws std::runtime_error on invalid/expired
inline std::string jwt_verify(const std::string& token, const std::string& secret) {
    size_t p1 = token.find('.');
    size_t p2 = token.find('.', p1 + 1);
    if (p1 == std::string::npos || p2 == std::string::npos)
        throw std::runtime_error("malformed token");
    std::string signing = token.substr(0, p2);
    std::string sig64 = token.substr(p2 + 1);
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdLen = 0;
    HMAC(EVP_sha256(), secret.data(), (int)secret.size(),
         (const unsigned char*)signing.data(), signing.size(), md, &mdLen);
    std::string expected = b64url(md, mdLen);
    if (expected != sig64) throw std::runtime_error("bad signature");
    std::string payload = b64url_decode(token.substr(p1 + 1, p2 - p1 - 1));
    // crude exp check
    size_t e = payload.find("\"exp\":");
    if (e == std::string::npos) throw std::runtime_error("no expiry");
    long exp = std::stol(payload.substr(e + 6));
    if ((long)time(nullptr) > exp) throw std::runtime_error("token expired");
    size_t s = payload.find("\"sub\":\"");
    if (s == std::string::npos) throw std::runtime_error("no subject");
    return payload.substr(s + 7, payload.find('"', s + 7) - (s + 7));
}

} // namespace auth
