#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

// LogiSupply Case 5 - Flaw 5 (Temp file race / TOCTOU), VULNERABLE version.
// A static name in a shared directory is checked and then opened later.
// The gap between check and use lets an attacker swap in a symlink/hard link.

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: InventoryExport <shared-dir> <window-ms>" << std::endl;
        return 2;
    }
    std::filesystem::path sharedDir = argv[1];
    int windowMs = std::atoi(argv[2]);
    std::filesystem::create_directories(sharedDir);
    std::filesystem::path target = sharedDir / "inventory_export.tmp";

    if (std::filesystem::exists(target)) {
        std::cerr << "phase=rejected reason=path_exists target=" << target.string() << std::endl;
        return 4;
    }
    std::cout << "phase=checked file=" << target.filename().string()
              << " exists=false" << std::endl;

    // Processing window: the check above and the open below are separate actions.
    std::this_thread::sleep_for(std::chrono::milliseconds(windowMs));

    std::ofstream out(target, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "phase=failed target=" << target.string() << std::endl;
        return 3;
    }
    const std::string payload =
            "sku,stock\nSKU-001,0\nSKU-002,17\nSKU-003,4\n";
    out << payload;
    out.flush();
    out.close();
    std::cout << "phase=written file=" << target.filename().string()
              << " bytes=" << payload.size() << std::endl;
    return 0;
}
