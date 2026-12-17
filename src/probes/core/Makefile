# ==============================================================================
# FILE: src/probes/core/Makefile
# DESCRIPTION: Builds base_trace.bpf.o, the CO-RE probe object loaded by the
#              agent through libbpf (src/probes/backend_core.py, D-051). Runs on
#              the BUILD host only; the inspected host needs libbpf and a kernel
#              with BTF, never clang, bpftool or kernel headers.
#
# USAGE:       make          vmlinux.h from this host's BTF, then the object
#              (a vmlinux.h made elsewhere can be copied here before make)
#              make clean
#
# REQUIREMENTS: clang, llvm-strip, bpftool, libbpf-devel (bpf/*.h headers).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

CLANG      ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL    ?= bpftool
ARCH       ?= $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/;s/ppc64le/powerpc/;s/s390x/s390/')

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -Wall

.PHONY: all clean

all: base_trace.bpf.o

# Through a temporary file: a failing bpftool does not leave an empty vmlinux.h (AUD-130).
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp
	mv $@.tmp $@

# DWARF stripped (-g); the .BTF and .BTF.ext sections that CO-RE needs stay.
base_trace.bpf.o: base_trace.bpf.c common.h vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -I. -c $< -o $@
	$(LLVM_STRIP) -g $@

clean:
	rm -f base_trace.bpf.o vmlinux.h
