# hvmm: a small Type-2 hypervisor in C++20

Runs a bare-metal 64-bit guest under Intel VT-x or AMD-V, using Linux KVM as the
kernel-side driver for the CPU extensions. No QEMU, no libvirt.

## Run it on Windows (WSL2)

Needs Windows 11 and virtualization enabled in BIOS/UEFI.

In PowerShell (first time only, as Administrator, then reboot): `wsl --install`

Then, in PowerShell, from the folder holding the zip:

    wsl
    sudo apt update && sudo apt install -y build-essential unzip
    unzip hvmm.zip -d ~ && cd ~/hvmm
    ls -l /dev/kvm          # must exist
    make test               # no KVM needed
    make all && sudo make run

A successful run prints `hypervisor signature: HVMMHVMMHVMM`,
`ALL GUEST CHECKS PASSED` and `exit=0 blocked_writes=1 integrity=ok`.

## Things to try

    sudo ./build/hvmm --strict build/guest.bin            # killed on tampering (exit 123)
    sudo ./build/hvmm --trace 20 build/guest.bin          # single-step 20 instructions
    sudo ./build/hvmm --break 0x100000 build/guest.bin    # hardware breakpoint
    sudo ./build/hvmm --dirty --stats build/guest.bin     # written pages, VM exit counts
    ./build/hvmm --help

## Layout

| File | Role |
|---|---|
| `src/kvm.cpp` | VM and vCPU setup, long mode, CPUID, memory slots, exits, debugging |
| `src/monitor.hpp` | Serial port, hypercalls, write protection policy, integrity hash |
| `src/memory.hpp` | Guest RAM, bounds checks, page tables, GDT, slot splitting |
| `guest/guest.cpp` | Freestanding demo kernel |
| `tests/` | Unit tests and a no-KVM harness |

## How write protection works

Protected pages become read-only KVM memory slots. A guest write causes a VM exit;
the monitor logs it and discards it. The guest's own page tables cannot override this.

## Test status

* Tested: unit tests, and the real guest binary driving the real device and policy
  code through the ptrace harness.
* **Not tested: `src/kvm.cpp` has been compiled but never executed**, because the
  build machine had no `/dev/kvm`.
* The harness is not virtualization. It gives no isolation and uses `mprotect` in
  place of memory slots. Only run the bundled guest in it.

## Limits

One vCPU. No interrupts, disk or network. It cannot boot Linux or Windows, and it
does not virtualize the already-running host OS. It is a learning VMM, not a
hardened sandbox: do not run live malware in it.

With `--trace` or `--break`, KVM may skip a debug stop right after an emulated
instruction such as port I/O.
