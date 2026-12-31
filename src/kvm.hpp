// Hardware backend: drives Intel VT-x / AMD-V through /dev/kvm.
#pragma once
#include <linux/kvm.h>

#include <map>
#include <set>

#include "monitor.hpp"

namespace hv {

struct Options {
    unsigned timeout_ms = 5000;
    uint64_t trace = 0;       // number of instructions to single-step
    uint64_t breakpoint = 0;  // hardware breakpoint address, 0 = none
    bool dirty = false;       // log pages the guest writes
    bool regs = false;        // dump registers on exit
};

class Fd {
public:
    explicit Fd(int fd = -1) : fd_(fd) {}
    ~Fd() {
        if (fd_ >= 0) close(fd_);
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    void reset(int fd) {
        if (fd_ >= 0) close(fd_);
        fd_ = fd;
    }
    int get() const { return fd_; }

private:
    int fd_;
};

class KvmMachine {
public:
    KvmMachine(GuestMemory& mem, Monitor& mon, const Options& opt);
    ~KvmMachine();

    // Run until the guest stops. Returns the exit code.
    int run();
    void print_stats() const;
    void print_dirty();

private:
    void setup_cpuid();
    void setup_registers();
    bool apply_slots(const std::vector<Range>& prot);
    void collect_dirty();
    void set_debug();
    void dump_regs(const char* why);
    Verdict handle_exit();

    GuestMemory& mem_;
    Monitor& mon_;
    Options opt_;
    Fd kvm_, vm_, vcpu_;
    kvm_run* run_ = nullptr;
    size_t run_size_ = 0;
    std::vector<Slot> slots_;
    std::set<uint64_t> dirty_;
    std::map<uint32_t, uint64_t> stats_;
    uint64_t traced_ = 0;
    bool stepping_over_bp_ = false;
};

}  // namespace hv
