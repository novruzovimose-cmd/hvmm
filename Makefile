CXX      ?= g++
CXXFLAGS ?= -std=c++20 -O2 -g -Wall -Wextra -Wpedantic
B        := build
HDRS     := include/abi.h src/memory.hpp src/monitor.hpp src/kvm.hpp

GUESTFLAGS := -std=c++20 -O2 -Wall -Wextra -ffreestanding -fno-pic -fno-pie -no-pie -nostdlib -static \
  -mno-red-zone -mgeneral-regs-only -fno-exceptions -fno-rtti -fno-stack-protector \
  -fno-asynchronous-unwind-tables -fcf-protection=none -fno-tree-loop-distribute-patterns \
  -Wl,--build-id=none -Wl,-T,guest/linker.ld

all: $(B)/hvmm $(B)/guest.bin

$(B):
	mkdir -p $(B)

$(B)/hvmm: src/main.cpp src/kvm.cpp $(HDRS) | $(B)
	$(CXX) $(CXXFLAGS) src/main.cpp src/kvm.cpp -o $@

$(B)/guest.elf: guest/guest.cpp guest/linker.ld include/abi.h | $(B)
	$(CXX) $(GUESTFLAGS) guest/guest.cpp -o $@

$(B)/guest.bin: $(B)/guest.elf
	objcopy -O binary $< $@

$(B)/unit_tests: tests/unit_tests.cpp $(HDRS) | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/harness: tests/native_harness.cpp $(HDRS) | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

# Works without KVM.
test: $(B)/unit_tests $(B)/harness $(B)/guest.bin
	$(B)/unit_tests
	$(B)/harness $(B)/guest.bin "typed by the host"

# Needs /dev/kvm: real hardware virtualization.
run: all
	$(B)/hvmm --stats --input "typed by the host" $(B)/guest.bin

clean:
	rm -rf $(B)

.PHONY: all test run clean
