#ifndef ANTIBODY_COLLECTOR_TYPES_H
#define ANTIBODY_COLLECTOR_TYPES_H

/*
 * Minimal CO-RE type definitions for the Linux collector program (N10).
 *
 * We only need a handful of kernel types/fields, so instead of shipping a
 * multi-megabyte generated vmlinux.h we declare the accessed fields with BTF
 * `preserve_access_index`; libbpf relocates them against the target kernel's
 * BTF at load time (CO-RE). Layout here does not need to match the kernel for
 * preserved structs; only type/field names and accessed field types do.
 */

#ifndef __user
#define __user
#endif

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed char __s8;
typedef short __s16;
typedef int __s32;
typedef long long __s64;
typedef __u16 __be16;
typedef __u32 __be32;
typedef __u32 __wsum;
typedef __u16 __sum16;

/* enum bpf_map_type values needed by the BTF-defined maps below (uapi/linux/bpf.h). */
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_RINGBUF 27


#include <stdbool.h>

struct task_struct {
  __u64 start_time;
} __attribute__((preserve_access_index));

struct in6_addr {
  __u8 bytes[16];
} __attribute__((preserve_access_index));

struct sock_common {
  __u16 skc_family;
  __u16 skc_num;
  __be16 skc_dport;
  __be32 skc_daddr;
  __be32 skc_rcv_saddr;
  struct in6_addr skc_v6_daddr;
  struct in6_addr skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));

struct sock {
  struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct msghdr {
  void *msg_name;
} __attribute__((preserve_access_index));

struct bpf_pidns_info {
  __u32 pid;
  __u32 tgid;
};

struct sockaddr {
  unsigned short sa_family;
  char sa_data[14];
};

struct in_addr {
  __be32 s_addr;
};

struct sockaddr_in {
  unsigned short sin_family;
  __be16 sin_port;
  struct in_addr sin_addr;
  unsigned char pad[8];
};

struct sockaddr_in6 {
  unsigned short sin6_family;
  __be16 sin6_port;
  __be32 sin6_flowinfo;
  struct in6_addr sin6_addr;
  __u32 sin6_scope_id;
};

#ifdef __TARGET_ARCH_x86
struct pt_regs {
  unsigned long r15, r14, r13, r12, bp, bx, r11, r10, r9, r8, ax, cx, dx, si, di;
  unsigned long orig_ax, ip, cs, flags, sp, ss;
};
#else
struct pt_regs {
  unsigned long regs[31];
  unsigned long sp;
  unsigned long pc;
  unsigned long pstate;
};
#endif

#endif /* ANTIBODY_COLLECTOR_TYPES_H */
