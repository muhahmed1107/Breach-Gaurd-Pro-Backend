// Unit tests for Breach Guard Pro (no external test framework needed)
#include "../src/auth.hpp"
#include <cassert>
#include <iostream>

static int passed = 0, failed = 0;
#define CHECK(cond, name) do { \
    if (cond) { passed++; std::cout << "PASS: " << name << "\n"; } \
    else      { failed++; std::cout << "FAIL: " << name << "\n"; } \
} while (0)

int main() {
    // password hashing
    std::string salt = auth::gen_salt();
    std::string h1 = auth::hash_password("correct horse", salt);
    CHECK(h1.size() == 64, "hash length is 64 hex chars");
    CHECK(h1 != auth::hash_password("correct horse", auth::gen_salt()), "different salt -> different hash");
    CHECK(auth::verify_password("correct horse", salt, h1), "verify correct password");
    CHECK(!auth::verify_password("wrong password", salt, h1), "verify wrong password rejected");

    // jwt
    std::string tok = auth::jwt_sign("42", "test-secret", 3600);
    CHECK(auth::jwt_verify(tok, "test-secret") == "42", "jwt roundtrip");
    bool threw = false;
    try { auth::jwt_verify(tok, "wrong-secret"); } catch (...) { threw = true; }
    CHECK(threw, "jwt with wrong secret rejected");

    std::string expired = auth::jwt_sign("42", "test-secret", -10);
    threw = false;
    try { auth::jwt_verify(expired, "test-secret"); } catch (...) { threw = true; }
    CHECK(threw, "expired jwt rejected");

    // sha1 (k-anonymity prefix used by HIBP)
    CHECK(auth::sha1_hex("password") == "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
          "sha1_hex('password') matches known value");

    std::cout << "\n" << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
