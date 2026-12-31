#include "kvm.hpp"

#include <fcntl.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/time.h>

#include <cstdio>
#include <stdexcept>

namespace hv {
namespace {

// Set by the SIGALRM handler so that KVM_RUN returns even if the guest loops.
volatile sig_atomic_t g_timed_out = 0;
kvm_run* g_run = nullptr;

void on_alarm(int) {
    g_timed_out = 1;
    if (g_run) g_run->immediate_exit = 1;
}

template <typename T>
int xioctl(int fd, unsigned long req, T arg, const char* name) {
    int r = ioctl(fd, req, arg);
    if (r < 0) fail(name);
    return r;
}
#define IOCTL(fd, req, arg) xioctl((fd), (req), (arg), #req)

}  // namespace

KvmMachine::KvmMachine(GuestMemory& mem, Monitor& mon, const Options& opt) : mem_(mem), mon_(mon), opt_(opt) {
    kvm_.reset(open("/dev/kvm", O_RDWR | O_CLOEXEC));
    if (kvm_.get() < 0) fail("open /dev/kvm (is virtualization enabled, and do you have permission?)");
    if (IOCTL(kvm_.get(), KVM_GET_API_VERSION, 0) != KVM_API_VERSION)
        throw std::runtime_error("unsupported KVM API version");
    if (IOCTL(kvm_.get(), KVM_CHECK_EXTENSION, KVM_CAP_READONLY_MEM) <= 0)
        throw std::runtime_error("KVM lacks read-only memory support");

    vm_.reset(IOCTL(kvm_.get(), KVM_CREATE_VM, 0));
    IOCTL(vm_.get(), KVM_SET_TSS_ADDR, 0xfffbd000UL);  // needed on some Intel CPUs
    if (!apply_slots({})) fail("KVM_SET_USER_MEMORY_REGION");

    vcpu_.reset(IOCTL(vm_.get(), KVM_CREATE_VCPU, 0));
    run_size_ = static_cast<size_t>(IOCTL(kvm_.get(), KVM_GET_VCPU_MMAP_SIZE, 0));
    void* p = mmap(nullptr, run_size_, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_.get(), 0);
    if (p == MAP_FAILED) fail("mmap kvm_run");
    run_ = static_cast<kvm_run*>(p);

    setup_cpuid();  // must precede enabling long mode
    setup_registers();
    mon_.set_protector([this](const std::vector<Range>& r) { return apply_slots(r); });
    if (opt_.trace || opt_.breakpoint) set_debug();
}

KvmMachine::~KvmMachine() {
    g_run = nullptr;
    if (run_) munmap(run_, run_size_);
}

bool KvmMachine::apply_slots(const std::vector<Range>& prot) {
    collect_dirty();  // deleting a slot discards its log
    for (size_t i = 0; i < slots_.size(); ++i) {
        kvm_userspace_memory_region del{};
        del.slot = static_cast<uint32_t>(i);
        if (ioctl(vm_.get(), KVM_SET_USER_MEMORY_REGION, &del) < 0) return false;
    }
    slots_ = split_slots(mem_.size(), prot);
    for (size_t i = 0; i < slots_.size(); ++i) {
        kvm_userspace_memory_region r{};
        r.slot = static_cast<uint32_t>(i);
        r.flags = slots_[i].readonly ? KVM_MEM_READONLY : (opt_.dirty ? KVM_MEM_LOG_DIRTY_PAGES : 0);
        r.guest_phys_addr = slots_[i].gpa;
        r.memory_size = slots_[i].size;
        r.userspace_addr = reinterpret_cast<uint64_t>(mem_.host() + slots_[i].gpa);
        // A half-built memory map cannot be run safely, so give up loudly.
        if (ioctl(vm_.get(), KVM_SET_USER_MEMORY_REGION, &r) < 0) fail("KVM_SET_USER_MEMORY_REGION");
    }
    return true;
}

void KvmMachine::setup_cpuid() {
    constexpr uint32_t kMax = 256;
    std::vector<uint8_t> buf(sizeof(kvm_cpuid2) + kMax * sizeof(kvm_cpuid_entry2), 0);
    auto* c = reinterpret_cast<kvm_cpuid2*>(buf.data());
    c->nent = kMax;
    IOCTL(kvm_.get(), KVM_GET_SUPPORTED_CPUID, c);

    // Drop KVM's own hypervisor leaves and advertise ours.
    uint32_t n = 0;
    for (uint32_t i = 0; i < c->nent; ++i) {
        kvm_cpuid_entry2 e = c->entries[i];
        if ((e.function & 0xFFFFFF00u) == 0x40000000u) continue;
        if (e.function == 1) e.ecx |= 1u << 31;  // "running under a hypervisor"
        c->entries[n++] = e;
    }
    if (n >= kMax) throw std::runtime_error("CPUID table full");
    kvm_cpuid_entry2 sig{};
    sig.function = 0x40000000u;
    sig.eax = 0x40000000u;
    std::memcpy(&sig.ebx, "HVMM", 4);
    std::memcpy(&sig.ecx, "HVMM", 4);
    std::memcpy(&sig.edx, "HVMM", 4);
    c->entries[n++] = sig;
    c->nent = n;
    IOCTL(vcpu_.get(), KVM_SET_CPUID2, c);
}

void KvmMachine::setup_registers() {
    build_boot_tables(mem_);
    kvm_sregs s{};
    IOCTL(vcpu_.get(), KVM_GET_SREGS, &s);

    kvm_segment code{};
    code.limit = 0xFFFFFFFF;
    code.selector = 0x08;
    code.type = 11;  // execute/read, accessed
    code.present = 1;
    code.s = 1;
    code.l = 1;
    code.g = 1;
    kvm_segment data = code;
    data.selector = 0x10;
    data.type = 3;  // read/write, accessed
    data.l = 0;
    data.db = 1;

    s.cs = code;
    s.ds = s.es = s.fs = s.gs = s.ss = data;
    s.gdt.base = kGdt;
    s.gdt.limit = 3 * 8 - 1;
    s.idt = {};  // no handlers: any guest exception becomes a triple fault
    s.cr3 = kPml4;
    s.cr4 = 1u << 5;       // PAE
    s.cr0 = 0x80050033u;   // PG AM WP NE ET MP PE
    s.efer = 0x500;        // LME | LMA
    IOCTL(vcpu_.get(), KVM_SET_SREGS, &s);

    kvm_regs r{};
    r.rip = abi::kGuestBase;
    r.rsp = mem_.size();
    r.rflags = 0x2;
    IOCTL(vcpu_.get(), KVM_SET_REGS, &r);
}

void KvmMachine::set_debug() {
    kvm_guest_debug d{};
    const bool step = traced_ < opt_.trace || stepping_over_bp_;
    const bool bp = opt_.breakpoint && !stepping_over_bp_;
    if (step || bp) d.control = KVM_GUESTDBG_ENABLE;
    if (step) d.control |= KVM_GUESTDBG_SINGLESTEP;
    if (bp) {
        d.control |= KVM_GUESTDBG_USE_HW_BP;
        d.arch.debugreg[0] = opt_.breakpoint;
        d.arch.debugreg[7] = 0x401;  // enable DR0, break on execute
    }
    IOCTL(vcpu_.get(), KVM_SET_GUEST_DEBUG, &d);
}

void KvmMachine::dump_regs(const char* why) {
    kvm_regs r{};
    if (ioctl(vcpu_.get(), KVM_GET_REGS, &r) < 0) return;
    auto v = [](uint64_t x) { return static_cast<unsigned long long>(x); };
    std::fprintf(stderr,
                 "[vmm] registers (%s)\n"
                 "  rip=%016llx rsp=%016llx rflags=%llx\n"
                 "  rax=%016llx rbx=%016llx rcx=%016llx rdx=%016llx\n"
                 "  rsi=%016llx rdi=%016llx rbp=%016llx r8 =%016llx\n",
                 why, v(r.rip), v(r.rsp), v(r.rflags), v(r.rax), v(r.rbx), v(r.rcx), v(r.rdx), v(r.rsi), v(r.rdi),
                 v(r.rbp), v(r.r8));
}

Verdict KvmMachine::handle_exit() {
    ++stats_[run_->exit_reason];
    switch (run_->exit_reason) {
        case KVM_EXIT_IO: {
            auto* data = reinterpret_cast<uint8_t*>(run_) + run_->io.data_offset;
            const bool write = run_->io.direction == KVM_EXIT_IO_OUT;
            for (uint32_t i = 0; i < run_->io.count; ++i)
                if (mon_.io(run_->io.port, write, data + i * run_->io.size, run_->io.size) == Verdict::Stop)
                    return Verdict::Stop;
            return Verdict::Continue;
        }
        case KVM_EXIT_MMIO: {
            const uint64_t a = run_->mmio.phys_addr;
            if (run_->mmio.is_write && mem_.contains(a, run_->mmio.len))
                return mon_.blocked_write(a, run_->mmio.data, run_->mmio.len);
            std::fprintf(stderr, "[vmm] guest accessed unmapped address 0x%llx\n", static_cast<unsigned long long>(a));
            return mon_.stop(kExitFault);
        }
        case KVM_EXIT_DEBUG: {
            const uint64_t pc = run_->debug.arch.pc;
            if (stepping_over_bp_) {
                stepping_over_bp_ = false;
            } else if (opt_.breakpoint && pc == opt_.breakpoint) {
                dump_regs("breakpoint");
                stepping_over_bp_ = true;
            }
            if (traced_ < opt_.trace) {
                std::fprintf(stderr, "[trace] rip=0x%llx\n", static_cast<unsigned long long>(pc));
                ++traced_;
            }
            set_debug();
            return Verdict::Continue;
        }
        case KVM_EXIT_HLT:
            return mon_.stop(0);
        case KVM_EXIT_SHUTDOWN:
            std::fprintf(stderr, "[vmm] guest triple-faulted\n");
            dump_regs("fault");
            return mon_.stop(kExitFault);
        case KVM_EXIT_FAIL_ENTRY:
            std::fprintf(stderr, "[vmm] VM entry failed, hardware reason 0x%llx\n",
                         static_cast<unsigned long long>(run_->fail_entry.hardware_entry_failure_reason));
            return mon_.stop(kExitFault);
        default:
            std::fprintf(stderr, "[vmm] unhandled exit reason %u\n", run_->exit_reason);
            dump_regs("unhandled");
            return mon_.stop(kExitFault);
    }
}

int KvmMachine::run() {
    g_run = run_;
    g_timed_out = 0;
    struct sigaction sa{};
    sa.sa_handler = on_alarm;  // no SA_RESTART: KVM_RUN must return EINTR
    sigaction(SIGALRM, &sa, nullptr);
    itimerval t{};
    t.it_value.tv_sec = opt_.timeout_ms / 1000;
    t.it_value.tv_usec = (opt_.timeout_ms % 1000) * 1000;
    setitimer(ITIMER_REAL, &t, nullptr);

    for (;;) {
        if (g_timed_out) {
            std::fprintf(stderr, "[vmm] time limit reached\n");
            dump_regs("timeout");
            mon_.stop(kExitTimeout);
            break;
        }
        if (ioctl(vcpu_.get(), KVM_RUN, 0) < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            fail("KVM_RUN");
        }
        if (handle_exit() == Verdict::Stop) break;
    }
    t = {};
    setitimer(ITIMER_REAL, &t, nullptr);
    if (opt_.regs) dump_regs("exit");
    return mon_.exit_code();
}

void KvmMachine::collect_dirty() {
    if (!opt_.dirty) return;
    for (size_t i = 0; i < slots_.size(); ++i) {
        if (slots_[i].readonly) continue;
        const uint64_t pages = slots_[i].size / abi::kPageSize;
        std::vector<uint64_t> bits((pages + 63) / 64, 0);
        kvm_dirty_log log{};
        log.slot = static_cast<uint32_t>(i);
        log.dirty_bitmap = bits.data();
        if (ioctl(vm_.get(), KVM_GET_DIRTY_LOG, &log) < 0) continue;
        for (uint64_t p = 0; p < pages; ++p)
            if (bits[p / 64] >> (p % 64) & 1) dirty_.insert(slots_[i].gpa + p * abi::kPageSize);
    }
}

void KvmMachine::print_dirty() {
    collect_dirty();
    std::fprintf(stderr, "[vmm] %zu pages written:", dirty_.size());
    for (uint64_t a : dirty_) std::fprintf(stderr, " 0x%llx", static_cast<unsigned long long>(a));
    std::fputc('\n', stderr);
}

void KvmMachine::print_stats() const {
    for (const auto& [reason, n] : stats_) {
        const char* name = reason == KVM_EXIT_IO      ? "io"
                           : reason == KVM_EXIT_MMIO  ? "mmio"
                           : reason == KVM_EXIT_HLT   ? "hlt"
                           : reason == KVM_EXIT_DEBUG ? "debug"
                                                      : "other";
        std::fprintf(stderr, "[vmm] exits %-6s %llu\n", name, static_cast<unsigned long long>(n));
    }
}

}  // namespace hv
