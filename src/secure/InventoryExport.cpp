#include <windows.h>
#include <bcrypt.h>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <string>

// LogiSupply Case 5 - Flaw 5 (Temp file race / TOCTOU), SECURE version.
// The export goes to a random, unpredictable name in a dedicated export
// directory and is created atomically with CREATE_NEW. An existing file or
// link can never be followed. Directory ACL hardening is a deployment step.

static bool randomHex(std::string& out) {
    unsigned char buffer[8];
    NTSTATUS status = BCryptGenRandom(nullptr, buffer, sizeof(buffer),
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status != 0) {
        return false;
    }
    char hex[17];
    for (int i = 0; i < 8; ++i) {
        std::snprintf(hex + (i * 2), 3, "%02x", buffer[i]);
    }
    hex[16] = '\0';
    out = hex;
    return true;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: InventoryExport <export-dir>" << std::endl;
        return 2;
    }
    std::filesystem::path exportDir = argv[1];
    std::filesystem::create_directories(exportDir);

    HANDLE handle = INVALID_HANDLE_VALUE;
    std::string fileName;
    for (int attempt = 0; attempt < 5; ++attempt) {
        std::string suffix;
        if (!randomHex(suffix)) {
            std::cerr << "phase=failed reason=csprng" << std::endl;
            return 5;
        }
        fileName = "inventory-export-" + suffix + ".tmp";
        std::filesystem::path candidate = exportDir / fileName;
        handle = CreateFileA(candidate.string().c_str(), GENERIC_WRITE, 0, nullptr,
                             CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle != INVALID_HANDLE_VALUE) {
            break;
        }
        if (GetLastError() != ERROR_FILE_EXISTS) {
            std::cerr << "phase=failed reason=createfile error=" << GetLastError() << std::endl;
            return 3;
        }
    }
    if (handle == INVALID_HANDLE_VALUE) {
        std::cerr << "phase=failed reason=name_collision" << std::endl;
        return 3;
    }

    const std::string payload =
            "sku,stock\nSKU-001,0\nSKU-002,17\nSKU-003,4\n";
    DWORD written = 0;
    BOOL ok = WriteFile(handle, payload.data(), (DWORD)payload.size(), &written, nullptr);
    if (!ok || written != payload.size()) {
        CloseHandle(handle);
        std::cerr << "phase=failed reason=write" << std::endl;
        return 3;
    }
    FlushFileBuffers(handle);
    CloseHandle(handle);
    std::cout << "phase=created file=" << fileName
              << " bytes=" << written
              << " method=CREATE_NEW+random-name" << std::endl;
    return 0;
}
