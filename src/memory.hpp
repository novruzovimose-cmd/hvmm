// Guest physical memory and the data structures that live in it.
#pragma once
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <system_error>
#include <vector>

#include "../include/abi.h"

namespace hv {

[[noreturn]] inline void fail(const char* what) {
    throw std::system_error(errno, std::generic_category(), what);
}

// Guest RAM, backed by a memfd so it can be mapped more than once.
class GuestMemory {
public:
    explicit GuestMemory(size_t size) : size_(size) {
        fd_ = memfd_create("guest-ram", MFD_CLOEXEC);
        if (fd_ < 0) fail("memfd_create");
        if (ftruncate(fd_, static_cast<off_t>(size)) < 0) {
            close(fd_);
            fail("ftruncate");
        }
        void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
        if (p == MAP_FAILED) {
            close(fd_);
            fail("mmap guest ram");
        }
        base_ = static_cast<uint8_t*>(p);
    }
    ~GuestMemory() {
        munmap(base_, size_);
        close(fd_);
    }
    GuestMemory(const GuestMemory&) = delete;
    GuestMemory& operator=(const GuestMemory&) = delete;

    size_t size() const { return size_; }
    int fd() const { return fd_; }
    uint8_t* host() const { return base_; }

    // Overflow-safe: guest-supplied addresses go through here.
    bool contains(uint64_t gpa, uint64_t len) const { return len <= size_ && gpa <= size_ - len; }
    uint8_t* at(uint64_t gpa, uint64_t len) const { return contains(gpa, len) ? base_ + gpa : nullptr; }

private:
    int fd_ = -1;
    uint8_t* base_ = nullptr;
    size_t size_;
};

struct Range {
    uint64_t gpa, len;
};
struct Slot {
    uint64_t gpa, size;
    bool readonly;
};

// Cover [0, ram) with contiguous slots; protected ranges become read-only slots.
inline std::vector<Slot> split_slots(uint64_t ram, const std::vector<Range>& prot) {
    std::vector<bool> ro(ram / abi::kPageSize, false);
    for (const auto& r : prot)
        for (uint64_t a = r.gpa; a < r.gpa + r.len; a += abi::kPageSize)
            if (a / abi::kPageSize < ro.size()) ro[a / abi::kPageSize] = true;

    std::vector<Slot> out;
    for (size_t i = 0; i < ro.size(); ++i) {
        if (!out.empty() && out.back().readonly == ro[i])
            out.back().size += abi::kPageSize;
        else
            out.push_back({i * abi::kPageSize, abi::kPageSize, ro[i]});
    }
    return out;
}

// Fixed low-memory addresses used for the 64-bit boot environment.
inline constexpr uint64_t kPml4 = 0x1000, kPdpt = 0x2000, kPd = 0x3000, kGdt = 0x4000;

// Identity-map the first 1 GiB with 2 MiB pages and install a minimal GDT.
inline void build_boot_tables(GuestMemory& m) {
    auto put = [&](uint64_t gpa, uint64_t v) { std::memcpy(m.at(gpa, 8), &v, 8); };
    put(kPml4, kPdpt | 0x3);  // present | writable
    put(kPdpt, kPd | 0x3);
    for (uint64_t i = 0; i < 512; ++i) put(kPd + i * 8, (i << 21) | 0x83);  // + huge page
    put(kGdt + 0, 0);
    put(kGdt + 8, 0x00AF9B000000FFFFULL);   // 64-bit code
    put(kGdt + 16, 0x00CF93000000FFFFULL);  // data
}

}  // namespace hv
