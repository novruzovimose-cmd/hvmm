#include <cstdio>
#include <string>

#include "../src/monitor.hpp"

static int failures = 0, checks = 0;
#define CHECK(x)                                                        \
    do {                                                                \
        ++checks;                                                       \
        if (!(x)) { ++failures; std::printf("FAIL line %d: %s\n", __LINE__, #x); } \
    } while (0)

static std::string slurp(FILE* f) {
    std::fflush(f);
    std::rewind(f);
    std::string s;
    for (int c; (c = std::fgetc(f)) != EOF;) s += static_cast<char>(c);
    return s;
}

int main() {
    hv::GuestMemory mem(4 << 20);
    CHECK(mem.contains(0, mem.size()));
    CHECK(!mem.contains(mem.size(), 1));
    CHECK(!mem.contains(~0ULL, 2));  // address wrap-around
    CHECK(!mem.contains(8, ~0ULL));

    auto s = hv::split_slots(4 << 20, {});
    CHECK(s.size() == 1 && s[0].size == (4u << 20) && !s[0].readonly);
    s = hv::split_slots(4 << 20, {{0x200000, 0x2000}, {0x201000, 0x2000}});
    CHECK(s.size() == 3 && s[1].gpa == 0x200000 && s[1].size == 0x3000 && s[1].readonly);
    uint64_t total = 0;
    for (auto& x : s) { CHECK(x.gpa == total); total += x.size; }
    CHECK(total == mem.size());

    hv::build_boot_tables(mem);
    uint64_t pde;
    std::memcpy(&pde, mem.at(hv::kPd + 8, 8), 8);
    CHECK(pde == (0x200000 | 0x83));

    FILE* out = std::tmpfile();
    FILE* log = std::tmpfile();
    hv::Monitor mon(mem, out, log);
    bool applied = false;
    mon.set_protector([&](const std::vector<hv::Range>&) { return applied = true; });

    for (uint8_t c : {0x68, 0x69, 0x1B, 0x0A}) mon.io(abi::kUartData, true, &c, 1);
    CHECK(slurp(out) == "hi?\n");  // escape byte neutralised

    mon.set_input("A");
    uint8_t v = 0;
    mon.io(abi::kUartStatus, false, &v, 1);
    CHECK(v == 0x61);
    mon.io(abi::kUartData, false, &v, 1);
    CHECK(v == 'A');
    mon.io(abi::kUartStatus, false, &v, 1);
    CHECK(v == 0x60);

    CHECK(!mon.protect(0x1000, 0x1000));    // page tables
    CHECK(!mon.protect(0x100001, 0x1000));  // unaligned
    CHECK(!mon.protect(0x100000, 0));
    CHECK(!mon.protect(mem.size(), 0x1000));
    CHECK(!applied);
    CHECK(mon.protect(0x200000, 0x1000) && applied);
    CHECK(mon.integrity_ok());
    mem.host()[0x200000] ^= 1;
    CHECK(!mon.integrity_ok());

    uint32_t bad = 0xFFFFFFF0;  // hypercall block outside RAM must not crash
    CHECK(mon.io(abi::kHyperPort, true, reinterpret_cast<uint8_t*>(&bad), 4) == hv::Verdict::Continue);

    uint8_t code = 7;
    CHECK(mon.io(abi::kExitPort, true, &code, 1) == hv::Verdict::Stop && mon.exit_code() == 7);
    CHECK(mon.blocked_write(0x200000, &code, 1) == hv::Verdict::Continue);
    mon.set_strict(true);
    CHECK(mon.blocked_write(0x200000, &code, 1) == hv::Verdict::Stop && mon.exit_code() == hv::kExitBlocked);

    std::printf("unit tests: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
