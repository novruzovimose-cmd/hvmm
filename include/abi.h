// Contract between the monitor and the guest. Included by both sides.
#pragma once
#include <stdint.h>

namespace abi {
inline constexpr uint16_t kUartData   = 0x3F8;
inline constexpr uint16_t kUartStatus = 0x3FD;
inline constexpr uint16_t kExitPort   = 0x0F4;  // write a byte: stop with that exit code
inline constexpr uint16_t kHyperPort  = 0x500;  // write guest-physical address of a Hypercall

inline constexpr uint64_t kGuestBase = 0x100000;  // load and entry address
inline constexpr uint64_t kPageSize  = 4096;

enum HyperNr : uint64_t { kProtect = 1, kLog = 2 };

struct Hypercall {
    uint64_t nr;
    uint64_t arg0;    // guest-physical address
    uint64_t arg1;    // length in bytes
    uint64_t result;  // 0 on success, written by the monitor
};
}  // namespace abi
