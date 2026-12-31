// TEST ONLY. This is NOT virtualization and gives NO isolation.
// Runs our own guest.bin in a ptrace'd child so the guest and the monitor can be
// tested on machines without /dev/kvm. Never feed it an untrusted image.
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>

#include "../src/monitor.hpp"

static void die(const char* m) {
    std::fprintf(stderr, "harness: %s\n", m);
    std::exit(2);
}

int main(int argc, char** argv) {
    if (argc < 2) die("usage: harness guest.bin [input]");
    std::ifstream f(argv[1], std::ios::binary);
    const std::vector<char> img{std::istreambuf_iterator<char>(f), {}};
    hv::GuestMemory mem(4 << 20);
    if (img.empty() || !mem.at(abi::kGuestBase, img.size())) die("bad image");
    std::memcpy(mem.at(abi::kGuestBase, img.size()), img.data(), img.size());

    // A lone `syscall` instruction, used to make the child call mprotect.
    void* tramp = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) die("mmap");
    std::memcpy(tramp, "\x0f\x05\xcc", 3);
    mprotect(tramp, 4096, PROT_READ | PROT_EXEC);

    const pid_t pid = fork();
    if (pid < 0) die("fork");
    if (pid == 0) {
        void* want = reinterpret_cast<void*>(abi::kGuestBase);
        void* got = mmap(want, mem.size() - abi::kGuestBase, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_SHARED | MAP_FIXED_NOREPLACE, mem.fd(), abi::kGuestBase);
        if (got != want || ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) _exit(1);
        alarm(20);
        raise(SIGSTOP);
        _exit(1);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) die("child did not start (ptrace allowed?)");
    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_EXITKILL);

    user_regs_struct r{};
    ptrace(PTRACE_GETREGS, pid, 0, &r);
    r.rip = abi::kGuestBase;
    r.rsp = mem.size();
    r.orig_rax = ~0ULL;
    ptrace(PTRACE_SETREGS, pid, 0, &r);

    hv::Monitor mon(mem);
    if (argc > 2) mon.set_input(argv[2]);
    mon.set_protector([&](const std::vector<hv::Range>& all) {
        const hv::Range& n = all.back();
        user_regs_struct save{}, call{};
        ptrace(PTRACE_GETREGS, pid, 0, &save);
        call = save;
        call.rax = SYS_mprotect;
        call.rdi = n.gpa;
        call.rsi = n.len;
        call.rdx = PROT_READ;
        call.rip = reinterpret_cast<uint64_t>(tramp);
        ptrace(PTRACE_SETREGS, pid, 0, &call);
        ptrace(PTRACE_SINGLESTEP, pid, 0, 0);
        int st = 0;
        waitpid(pid, &st, 0);
        ptrace(PTRACE_GETREGS, pid, 0, &call);
        ptrace(PTRACE_SETREGS, pid, 0, &save);
        return call.rax == 0;
    });

    hv::Verdict verdict = hv::Verdict::Continue;
    while (verdict == hv::Verdict::Continue) {
        ptrace(PTRACE_CONT, pid, 0, 0);
        if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status) || WSTOPSIG(status) != SIGSEGV)
            die("guest stopped unexpectedly");
        ptrace(PTRACE_GETREGS, pid, 0, &r);
        const uint8_t* ip = mem.at(r.rip, 3);
        if (!ip) die("rip outside guest RAM");
        unsigned len = 1;
        const auto port = static_cast<uint16_t>(r.rdx);
        uint8_t buf[8] = {};
        if (ip[0] == 0xEE || ip[0] == 0xEF) {  // out dx, al / eax
            std::memcpy(buf, &r.rax, 4);
            verdict = mon.io(port, true, buf, ip[0] == 0xEE ? 1 : 4);
        } else if (ip[0] == 0xEC) {  // in al, dx
            verdict = mon.io(port, false, buf, 1);
            r.rax = (r.rax & ~0xFFULL) | buf[0];
        } else if (ip[0] == 0xF4) {  // hlt
            verdict = mon.stop(0);
        } else if (ip[0] == 0x48 && ip[1] == 0x89 && ip[2] == 0x37) {  // mov [rdi], rsi
            bool guarded = false;
            for (const auto& g : mon.protected_ranges()) guarded |= r.rdi >= g.gpa && r.rdi < g.gpa + g.len;
            if (!guarded) die("unexpected write fault");
            std::memcpy(buf, &r.rsi, 8);
            verdict = mon.blocked_write(r.rdi, buf, 8);
            len = 3;
        } else {
            die("unsupported instruction faulted");
        }
        r.rip += len;
        ptrace(PTRACE_SETREGS, pid, 0, &r);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    std::fflush(stdout);
    std::fprintf(stderr, "[harness] exit=%d blocked_writes=%u integrity=%s\n", mon.exit_code(), mon.blocked_writes(),
                 mon.integrity_ok() ? "ok" : "VIOLATED");
    return mon.exit_code() || mon.blocked_writes() != 1 || !mon.integrity_ok();
}
