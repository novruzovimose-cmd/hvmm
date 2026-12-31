// Device emulation and policy. No KVM here, so it can be tested anywhere.
#pragma once
#include <cstdio>
#include <deque>
#include <functional>
#include <string>

#include "memory.hpp"

namespace hv {

enum class Verdict { Continue, Stop };

inline constexpr int kExitBlocked = 123, kExitTimeout = 124, kExitFault = 125;

inline uint64_t fnv1a(const uint8_t* p, size_t n) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

class Monitor {
public:
    // Applies protection in the backend (memslots or mprotect).
    using Protector = std::function<bool(const std::vector<Range>&)>;

    explicit Monitor(GuestMemory& mem, FILE* out = stdout, FILE* log = stderr)
        : mem_(mem), out_(out), log_(log) {}

    void set_protector(Protector p) { protector_ = std::move(p); }
    void set_input(const std::string& s) { input_.assign(s.begin(), s.end()); }
    void set_strict(bool s) { strict_ = s; }

    int exit_code() const { return code_; }
    unsigned blocked_writes() const { return blocked_; }
    const std::vector<Range>& protected_ranges() const { return ranges_; }

    Verdict stop(int code) {
        code_ = code;
        return Verdict::Stop;
    }

    bool protect(uint64_t gpa, uint64_t len) {
        constexpr uint64_t kMask = abi::kPageSize - 1;
        // Low memory holds page tables, which the CPU itself must write.
        if (!len || (gpa & kMask) || (len & kMask) || gpa < abi::kGuestBase || !mem_.contains(gpa, len)) return false;
        if (ranges_.size() >= 16 || !protector_) return false;
        auto next = ranges_;
        next.push_back({gpa, len});
        if (!protector_(next)) return false;
        ranges_ = std::move(next);
        hashes_.push_back(fnv1a(mem_.at(gpa, len), len));
        std::fprintf(log_, "[vmm] protected 0x%llx + 0x%llx\n", ull(gpa), ull(len));
        return true;
    }

    // Re-hash every protected range and compare with the hash taken at protect time.
    bool integrity_ok() const {
        for (size_t i = 0; i < ranges_.size(); ++i)
            if (fnv1a(mem_.at(ranges_[i].gpa, ranges_[i].len), ranges_[i].len) != hashes_[i]) return false;
        return true;
    }

    // One element of a port access. `data` holds `size` bytes.
    Verdict io(uint16_t port, bool write, uint8_t* data, unsigned size) {
        if (!write) {
            std::memset(data, 0xFF, size);
            if (port == abi::kUartStatus) data[0] = 0x60 | (input_.empty() ? 0 : 1);
            if (port == abi::kUartData) {
                data[0] = input_.empty() ? 0 : static_cast<uint8_t>(input_.front());
                if (!input_.empty()) input_.pop_front();
            }
            return Verdict::Continue;
        }
        switch (port) {
            case abi::kUartData:
                emit(data[0]);
                break;
            case abi::kExitPort:
                return stop(data[0]);
            case abi::kHyperPort: {
                if (size != 4) break;
                uint32_t gpa;
                std::memcpy(&gpa, data, 4);
                hypercall(gpa);
                break;
            }
            default:
                std::fprintf(log_, "[vmm] ignored write to port 0x%x\n", port);
        }
        return Verdict::Continue;
    }

    // The guest tried to write to read-only memory. The write is discarded.
    Verdict blocked_write(uint64_t gpa, const uint8_t* data, unsigned len) {
        uint64_t v = 0;
        std::memcpy(&v, data, std::min(len, 8u));
        if (++blocked_ <= 20)
            std::fprintf(log_, "[vmm] BLOCKED write of 0x%llx (%u bytes) to 0x%llx\n", ull(v), len, ull(gpa));
        return strict_ ? stop(kExitBlocked) : Verdict::Continue;
    }

private:
    static unsigned long long ull(uint64_t v) { return v; }

    // The guest is untrusted: never pass terminal escape sequences through.
    void emit(uint8_t c) {
        if (c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7F))
            std::fputc(c, out_);
        else if (c != '\r')
            std::fputc('?', out_);
        if (c == '\n') std::fflush(out_);
    }

    void hypercall(uint64_t gpa) {
        abi::Hypercall hc;
        uint8_t* p = mem_.at(gpa, sizeof hc);
        if (!p) {
            std::fprintf(log_, "[vmm] hypercall block outside RAM\n");
            return;
        }
        std::memcpy(&hc, p, sizeof hc);
        hc.result = 1;
        if (hc.nr == abi::kProtect) {
            hc.result = protect(hc.arg0, hc.arg1) ? 0 : 1;
        } else if (hc.nr == abi::kLog && hc.arg1 <= 256) {
            if (const uint8_t* s = mem_.at(hc.arg0, hc.arg1)) {
                std::fputs("[guest log] ", out_);
                for (uint64_t i = 0; i < hc.arg1; ++i) emit(s[i]);
                emit('\n');
                hc.result = 0;
            }
        }
        // Do not write the result into memory that is now protected.
        for (const auto& r : ranges_)
            if (gpa < r.gpa + r.len && r.gpa < gpa + sizeof hc) return;
        std::memcpy(p, &hc, sizeof hc);
    }

    GuestMemory& mem_;
    FILE* out_;
    FILE* log_;
    Protector protector_;
    std::deque<char> input_;
    std::vector<Range> ranges_;
    std::vector<uint64_t> hashes_;
    unsigned blocked_ = 0;
    int code_ = 0;
    bool strict_ = false;
};

}  // namespace hv
