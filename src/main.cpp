#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>

#include "kvm.hpp"

namespace {
const char* kUsage =
    "usage: hvmm [options] guest.bin\n"
    "  --mem MIB          guest RAM, 2..1024 (default 16)\n"
    "  --input TEXT       bytes the guest can read from its serial port\n"
    "  --protect A:LEN    make guest memory read-only from the start (page aligned)\n"
    "  --strict           kill the guest on its first blocked write\n"
    "  --trace N          single-step and print the first N instructions\n"
    "  --break ADDR       hardware breakpoint, dump registers on hit\n"
    "  --timeout-ms N     time limit, 0 = none (default 5000)\n"
    "  --dirty            list guest pages that were written\n"
    "  --stats            count VM exits\n"
    "  --regs             dump registers at exit\n";

uint64_t number(const std::string& s) {
    size_t used = 0;
    if (s.empty() || s[0] == '-') throw std::runtime_error("bad number: " + s);
    const uint64_t v = std::stoull(s, &used, 0);
    if (used != s.size()) throw std::runtime_error("bad number: " + s);
    return v;
}
}  // namespace

int main(int argc, char** argv) try {
    hv::Options opt;
    uint64_t mib = 16;
    bool strict = false, stats = false;
    std::string image, input;
    std::vector<hv::Range> protect;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (++i >= argc) throw std::runtime_error(a + " needs a value");
            return argv[i];
        };
        if (a == "--mem") mib = number(next());
        else if (a == "--input") input = next();
        else if (a == "--protect") {
            const std::string v = next();
            const auto colon = v.find(':');
            if (colon == std::string::npos) throw std::runtime_error("--protect wants ADDR:LEN");
            protect.push_back({number(v.substr(0, colon)), number(v.substr(colon + 1))});
        } else if (a == "--strict") strict = true;
        else if (a == "--trace") opt.trace = number(next());
        else if (a == "--break") opt.breakpoint = number(next());
        else if (a == "--timeout-ms") opt.timeout_ms = static_cast<unsigned>(number(next()));
        else if (a == "--dirty") opt.dirty = true;
        else if (a == "--stats") stats = true;
        else if (a == "--regs") opt.regs = true;
        else if (a == "--help") { std::fputs(kUsage, stdout); return 0; }
        else if (image.empty() && a[0] != '-') image = a;
        else throw std::runtime_error("unknown argument: " + a);
    }
    if (image.empty()) { std::fputs(kUsage, stderr); return 2; }
    if (mib < 2 || mib > 1024) throw std::runtime_error("--mem must be 2..1024");

    std::ifstream f(image, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + image);
    const std::vector<char> bytes{std::istreambuf_iterator<char>(f), {}};

    hv::GuestMemory mem(mib << 20);
    uint8_t* dst = mem.at(abi::kGuestBase, bytes.size());
    if (bytes.empty() || !dst) throw std::runtime_error("guest image is empty or does not fit in RAM");
    std::memcpy(dst, bytes.data(), bytes.size());

    hv::Monitor mon(mem);
    mon.set_input(input);
    mon.set_strict(strict);
    hv::KvmMachine vm(mem, mon, opt);
    for (const auto& r : protect)
        if (!mon.protect(r.gpa, r.len)) throw std::runtime_error("invalid --protect range");

    const int code = vm.run();
    std::fflush(stdout);
    if (stats) vm.print_stats();
    if (opt.dirty) vm.print_dirty();
    std::fprintf(stderr, "[vmm] exit=%d blocked_writes=%u integrity=%s\n", code, mon.blocked_writes(),
                 mon.integrity_ok() ? "ok" : "VIOLATED");
    return code;
} catch (const std::exception& e) {
    std::fprintf(stderr, "hvmm: %s\n", e.what());
    return 2;
}
