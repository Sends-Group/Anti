# Build the Linux eBPF CO-RE collector sidecar (antibody-collector-linux).
#
# Requirements (Debian/Ubuntu packages):
#   clang llvm libbpf-dev libelf-dev zlib1g-dev binutils make gcc
#   (bpftool and a generated vmlinux.h are NOT required: only the handful of
#    kernel types accessed by the program are declared with preserve_access_index
#    in collector_types.h and relocated by libbpf CO-RE at load time.)
#
# Output: ./antibody-collector-linux — a single userspace binary with the BPF
# ELF object embedded as a binary blob (`ld -r -b binary`).

CLANG      ?= clang
CC         ?= gcc
LD         ?= ld
ARCH       ?= $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
BINARY     ?= antibody-collector-linux
CFLAGS     ?= -g -O2 -Wall -Wextra -Wno-format-truncation
LDFLAGS    ?= -lbpf -lelf -lz
INSTALL_DIR ?= $(DESTDIR)/usr/local/libexec/antibody

.PHONY: all clean install

all: $(BINARY)

collector.bpf.o: collector.bpf.c collector.h collector_types.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -I. -c $< -o $@

collector_blob.o: collector.bpf.o
	$(LD) -r -b binary -o $@ $<

$(BINARY): main.c sha256.c sha256.h collector.h collector_blob.o
	$(CC) $(CFLAGS) -I. main.c sha256.c collector_blob.o -o $@ $(LDFLAGS)

install: $(BINARY)
	install -D -m 0755 $(BINARY) $(INSTALL_DIR)/collector-linux

clean:
	rm -f $(BINARY) collector.bpf.o collector_blob.o
