// A tiny freestanding 64-bit kernel that exercises the monitor. No OS, no libc.
#include "../include/abi.h"

asm(".section .text.start,\"ax\"\n"
    ".globl _start\n"
    "_start:\n"
    "  call guest_main\n"
    "1: hlt\n"
    "  jmp 1b\n"
    ".previous\n");

namespace {
inline void outb(uint16_t port, uint8_t v) { asm volatile("outb %0, %1" : : "a"(v), "d"(port)); }
inline void outl(uint16_t port, uint32_t v) { asm volatile("outl %0, %1" : : "a"(v), "d"(port) : "memory"); }
inline uint8_t inb(uint16_t port) {
    uint8_t v;
    asm volatile("inb %1, %0" : "=a"(v) : "d"(port));
    return v;
}

void putch(char c) {
    while (!(inb(abi::kUartStatus) & 0x20)) {}
    outb(abi::kUartData, static_cast<uint8_t>(c));
}
void print(const char* s) {
    while (*s) putch(*s++);
}
void print_num(uint64_t v) {
    char buf[24];
    int n = 0;
    do { buf[n++] = static_cast<char>('0' + v % 10); v /= 10; } while (v);
    while (n) putch(buf[--n]);
}

void cpuid(uint32_t leaf, uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    asm volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(leaf), "c"(0));
}

uint64_t hypercall(uint64_t nr, const void* addr, uint64_t len) {
    volatile abi::Hypercall hc{nr, reinterpret_cast<uint64_t>(addr), len, ~0ULL};
    outl(abi::kHyperPort, static_cast<uint32_t>(reinterpret_cast<uint64_t>(&hc)));
    return hc.result;
}

// Fixed encoding (48 89 37), which the native test harness recognises.
inline void poke(volatile uint64_t* p, uint64_t v) {
    asm volatile("movq %1, (%0)" : : "D"(p), "S"(v) : "memory");
}

// One whole page of "sensitive" data.
__attribute__((section(".protected"), used)) volatile uint64_t secret[abi::kPageSize / 8] = {0x600DC0DE};

uint8_t composite[100000];

unsigned count_primes() {
    unsigned n = 0;
    for (unsigned i = 2; i < sizeof composite; ++i) {
        if (composite[i]) continue;
        ++n;
        for (uint64_t j = uint64_t(i) * i; j < sizeof composite; j += i) composite[j] = 1;
    }
    return n;
}
}  // namespace

extern "C" void guest_main() {
    bool ok = true;
    print("Hello from the guest, running in 64-bit mode\n");

    uint32_t a, b, c, d;
    cpuid(1, a, b, c, d);
    if (c & (1u << 31)) {
        cpuid(0x40000000, a, b, c, d);
        char id[13] = {};
        for (int i = 0; i < 4; ++i) {
            id[i] = static_cast<char>(b >> (8 * i));
            id[4 + i] = static_cast<char>(c >> (8 * i));
            id[8 + i] = static_cast<char>(d >> (8 * i));
        }
        print("hypervisor signature: "); print(id); print("\n");
    } else {
        print("no hypervisor bit\n");
    }

    const unsigned primes = count_primes();
    print("primes below 100000: "); print_num(primes); print("\n");
    ok = ok && primes == 9592;

    const void* page = const_cast<const uint64_t*>(secret);
    const bool locked = hypercall(abi::kProtect, page, abi::kPageSize) == 0;
    print(locked ? "secret page locked\n" : "lock FAILED\n");
    poke(&secret[0], 0xBAD);  // attempted tampering
    const bool intact = secret[0] == 0x600DC0DE;
    print(intact ? "tamper attempt blocked\n" : "secret was TAMPERED\n");
    ok = ok && locked && intact;

    static const char msg[] = "hypercalls work";
    ok = hypercall(abi::kLog, msg, sizeof msg - 1) == 0 && ok;

    if (inb(abi::kUartStatus) & 1) {
        print("input: ");
        while (inb(abi::kUartStatus) & 1) putch(static_cast<char>(inb(abi::kUartData)));
        print("\n");
    }

    print(ok ? "ALL GUEST CHECKS PASSED\n" : "GUEST CHECKS FAILED\n");
    outb(abi::kExitPort, ok ? 0 : 1);
}
