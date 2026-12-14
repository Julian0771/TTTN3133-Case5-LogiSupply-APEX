#include <windows.h>
#include <bcrypt.h>
#include <cstdio>
#include <string>

// LogiSupply Case 5 - Flaw 2 (Weak PRNG for session keys), SECURE version.
// Tokens come from the operating-system CSPRNG (BCryptGenRandom).

static std::string nextToken() {
    unsigned char buffer[16];
    NTSTATUS status = BCryptGenRandom(nullptr, buffer, sizeof(buffer),
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status != 0) {
        return "ERROR";
    }
    char hex[33];
    for (int i = 0; i < 16; ++i) {
        std::snprintf(hex + (i * 2), 3, "%02x", buffer[i]);
    }
    hex[32] = '\0';
    return std::string(hex);
}

int main() {
    std::printf("generator=BCryptGenRandom\n");
    std::printf("token1=%s\n", nextToken().c_str());
    std::printf("token2=%s\n", nextToken().c_str());
    return 0;
}
