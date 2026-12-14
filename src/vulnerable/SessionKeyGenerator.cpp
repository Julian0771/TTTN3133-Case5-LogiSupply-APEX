#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <string>

// LogiSupply Case 5 - Flaw 2 (Weak PRNG for session keys), VULNERABLE version.
// Seed comes from wall-clock seconds and rand() is a statistical PRNG.
// An attacker who knows the approximate issue time can try nearby seeds.

static std::string nextToken() {
    std::string token;
    for (int i = 0; i < 4; ++i) {
        char part[16];
        std::snprintf(part, sizeof(part), "%08lx",
                      (unsigned long)std::rand() & 0xffffffffUL);
        token += part;
    }
    return token;
}

int main(int argc, char** argv) {
    long seed = (long)std::time(nullptr);
    if (argc > 1) {
        seed = std::strtol(argv[1], nullptr, 10);
    }
    std::srand((unsigned int)seed);
    std::string token1 = nextToken();
    std::string token2 = nextToken();
    std::printf("generator=rand_srand_time\n");
    std::printf("issued_at=%ld\n", seed);
    std::printf("token1=%s\n", token1.c_str());
    std::printf("token2=%s\n", token2.c_str());
    return 0;
}
