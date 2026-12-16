// SPDX-License-Identifier: MIT
/*
 * antibody collector-linux eBPF CO-RE program (N10)
 *
 * P0 sources (metadata only, never file contents or payload bytes):
 *   - process.exec : sched_process_exec tracepoint (filename + pid snapshot)
 *   - file.access  : sys_enter_openat / unlinkat / renameat2 / fchmodat / fchownat
 *                    Default filter: write/change/permission events plus
 *                    sensitive-path opens. file_capture=all captures every open.
 *   - net.connect  : tcp_connect / udp_sendmsg kprobes (local/remote endpoints,
 *                    proto, outbound); no packet payload is parsed.
 *
 * Every event reserves a fixed-size record in the ring buffer. If reservation
 * fails (backpressure) a per-source lost counter is incremented in `lost_counts`
 * and the userspace sidecar emits `lost` protocol messages (never silent).
 */

#include "collector_types.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "collector.h"

char LICENSE[] SEC("license") = "GPL";

/* Configuration written by userspace via an ARRAY map (key 0) after load. */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct collector_config);
} config SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, COLLECTOR_LOST_SOURCES);
  __type(key, __u32);
  __type(value, __u64);
} lost_counts SEC(".maps");

/* asm-generic fcntl open flags (x86_64 and arm64 use asm-generic). */
#define COL_O_WRONLY 0x1
#define COL_O_RDWR 0x2
#define COL_O_CREAT 0x40
#define COL_O_TRUNC 0x200
#define COL_O_APPEND 0x400

/* Tracepoint context layouts (uapi-independent, stable for these events). */
struct collector_trace_entry {
  unsigned short common_type;
  unsigned char common_flags;
  unsigned char common_preempt_count;
  int common_pid;
};

struct collector_sched_exec_ctx {
  struct collector_trace_entry common;
  unsigned int filename; /* __data_loc char[] */
  int pid;
  int old_pid;
};

struct collector_sys_enter_ctx {
  struct collector_trace_entry common;
  long id;
  unsigned long args[6];
};

static __always_inline struct collector_config *current_config(void) {
  __u32 key = 0;
  return bpf_map_lookup_elem(&config, &key);
}

static __always_inline __u16 bswap16(__u16 value) {
  return (__u16)((value << 8) | (value >> 8));
}

static __always_inline void record_lost(__u32 source) {
  __u64 *counter = bpf_map_lookup_elem(&lost_counts, &source);
  if (counter) {
    (*counter)++;
  }
}

static __always_inline struct collector_raw_event *reserve_event(__u32 type, __u32 lost_source) {
  struct collector_config *cfg = current_config();
  __u64 pid_tgid = bpf_get_current_pid_tgid();
  __u32 raw_tgid = (__u32)(pid_tgid >> 32);
  __u32 target_tgid = raw_tgid;
  if (cfg && cfg->pid_ns_ino != 0) {
    struct bpf_pidns_info ns;
    if (bpf_get_ns_current_pid_tgid(cfg->pid_ns_dev, cfg->pid_ns_ino, &ns, sizeof(ns)) == 0) {
      target_tgid = ns.tgid ? ns.tgid : ns.pid;
    }
  }
  /* Never observe the managing agent or the collector itself: recording,
   * DB writes and sidecar I/O must not feed back into the event stream.
   * Compare both raw and target-namespace PIDs (exclude values are passed
   * in the agent's PID namespace). */
  if (cfg &&
      (raw_tgid == cfg->exclude_pid1 || raw_tgid == cfg->exclude_pid2 ||
       target_tgid == cfg->exclude_pid1 || target_tgid == cfg->exclude_pid2)) {
    return 0;
  }
  struct collector_raw_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
  if (!event) {
    record_lost(lost_source);
    return 0;
  }
  event->ts_ns = bpf_ktime_get_ns();
  event->start_time_ns = 0;
  event->type = type;
  event->op = 0;
  event->pid = 0;
  event->raw_pid = 0;
  event->ppid = 0;
  event->uid = bpf_get_current_uid_gid() & 0xffffffff;
  event->flags = 0;
  event->family = 0;
  event->local_ip = 0;
  event->remote_ip = 0;
  event->local_ip6[0] = 0;
  event->local_ip6[1] = 0;
  event->local_ip6[2] = 0;
  event->local_ip6[3] = 0;
  event->remote_ip6[0] = 0;
  event->remote_ip6[1] = 0;
  event->remote_ip6[2] = 0;
  event->remote_ip6[3] = 0;
  event->local_port = 0;
  event->remote_port = 0;
  event->proto = 0;
  event->direction = 0;
  event->path[0] = 0;

  event->raw_pid = raw_tgid;
  event->pid = target_tgid;
  struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
  if (task) {
    event->start_time_ns = BPF_CORE_READ(task, start_time);
  }
  return event;
}

/*
 * Bounded substring matcher used only in the eBPF default file filter for
 * sensitive-path opens. The kernel cannot run policy globs; userspace policy
 * still evaluates full globs on delivered events, and `file_capture=all`
 * lifts this kernel-side pre-filter (metadata only, never contents).
 */
static __always_inline bool contains_lit(const char *path, const char *needle, int nlen) {
  if (nlen <= 0 || nlen > 32) {
    return false;
  }
  for (int i = 0; i < COLLECTOR_PATH_MAX - 1; i++) {
    if (path[i] == '\0') {
      break;
    }
    if (i + nlen >= COLLECTOR_PATH_MAX) {
      break;
    }
    bool ok = true;
    for (int j = 0; j < 32; j++) {
      if (j >= nlen) {
        break;
      }
      if (path[i + j] != needle[j]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      return true;
    }
  }
  return false;
}

static __always_inline bool sensitive_path(const char *path) {
  return contains_lit(path, ".ssh/", sizeof(".ssh/") - 1) ||
         contains_lit(path, ".aws/", sizeof(".aws/") - 1) ||
         contains_lit(path, ".gnupg/", sizeof(".gnupg/") - 1) ||
         contains_lit(path, "/etc/shadow", sizeof("/etc/shadow") - 1);
}

static __always_inline bool is_write_open(__u32 flags) {
  return (flags & (COL_O_WRONLY | COL_O_RDWR | COL_O_CREAT | COL_O_TRUNC | COL_O_APPEND)) != 0;
}

/* process.exec ------------------------------------------------------------ */
SEC("tracepoint/sched/sched_process_exec")
int on_sched_process_exec(struct collector_sched_exec_ctx *ctx) {
  struct collector_raw_event *event = reserve_event(COLLECTOR_EV_PROCESS_EXEC, COLLECTOR_LOST_PROCESS);
  if (!event) {
    return 0;
  }
  unsigned int loc = ctx->filename;
  unsigned int offset = loc & 0xffff;
  if (offset == 0 || offset >= 0xfff0) {
    bpf_ringbuf_discard(event, 0);
    return 0;
  }
  if (bpf_probe_read_kernel_str(event->path, sizeof(event->path), (const char *)ctx + offset) <= 0) {
    bpf_ringbuf_discard(event, 0);
    return 0;
  }
  bpf_ringbuf_submit(event, 0);
  return 0;
}

/* file.access ------------------------------------------------------------- */
SEC("tracepoint/syscalls/sys_enter_openat")
int on_openat(struct collector_sys_enter_ctx *ctx) {
  const char __user *filename = (const char __user *)(unsigned long)ctx->args[1];
  __u32 flags = (__u32)ctx->args[2];
  if (filename == 0) {
    return 0;
  }
  bool write = is_write_open(flags);
  struct collector_raw_event *event = reserve_event(COLLECTOR_EV_FILE_ACCESS, COLLECTOR_LOST_FILE);
  if (!event) {
    return 0;
  }
  if (bpf_probe_read_user_str(event->path, sizeof(event->path), filename) <= 0) {
    bpf_ringbuf_discard(event, 0);
    return 0;
  }
  /* Default filter: write/create/truncate/append + sensitive-path open/read.
   * `file_capture=all` captures all openat metadata. */
  struct collector_config *cfg = current_config();
  __u32 capture_all = cfg ? cfg->file_capture_all : 0;
  if (capture_all == 0 && !write && !sensitive_path(event->path)) {
    bpf_ringbuf_discard(event, 0);
    return 0;
  }
  event->op = write ? COLLECTOR_OP_WRITE : COLLECTOR_OP_READ;
  event->flags = flags;
  bpf_ringbuf_submit(event, 0);
  return 0;
}

static __always_inline int emit_path_op(const char __user *filename, __u32 op, __u32 flags) {
  if (filename == 0) {
    return 0;
  }
  struct collector_raw_event *event = reserve_event(COLLECTOR_EV_FILE_ACCESS, COLLECTOR_LOST_FILE);
  if (!event) {
    return 0;
  }
  if (bpf_probe_read_user_str(event->path, sizeof(event->path), filename) <= 0) {
    bpf_ringbuf_discard(event, 0);
    return 0;
  }
  event->op = op;
  event->flags = flags;
  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int on_unlinkat(struct collector_sys_enter_ctx *ctx) {
  return emit_path_op((const char __user *)(unsigned long)ctx->args[1], COLLECTOR_OP_UNLINK, (__u32)ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int on_renameat2(struct collector_sys_enter_ctx *ctx) {
  const char __user *old_name = (const char __user *)(unsigned long)ctx->args[1];
  const char __user *new_name = (const char __user *)(unsigned long)ctx->args[3];
  const char __user *chosen = new_name != 0 ? new_name : old_name;
  return emit_path_op(chosen, COLLECTOR_OP_RENAME, (__u32)ctx->args[4]);
}

SEC("tracepoint/syscalls/sys_enter_fchmodat")
int on_fchmodat(struct collector_sys_enter_ctx *ctx) {
  return emit_path_op((const char __user *)(unsigned long)ctx->args[1], COLLECTOR_OP_CHMOD, 0);
}

SEC("tracepoint/syscalls/sys_enter_fchownat")
int on_fchownat(struct collector_sys_enter_ctx *ctx) {
  return emit_path_op((const char __user *)(unsigned long)ctx->args[1], COLLECTOR_OP_CHOWN, (__u32)ctx->args[4]);
}

/* net.connect ------------------------------------------------------------- */
static __always_inline int emit_net_event(struct sock *sk, struct msghdr *msg, __u32 proto) {
  if (!sk) {
    return 0;
  }
  __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
  if (family != COLLECTOR_FAMILY_IPV4 && family != COLLECTOR_FAMILY_IPV6) {
    return 0;
  }
  __u16 local_port = BPF_CORE_READ(sk, __sk_common.skc_num);
  __u16 remote_port = bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
  __u32 remote_ip = 0;
  __u32 remote_ip6[4] = {0, 0, 0, 0};
  if (family == COLLECTOR_FAMILY_IPV4) {
    remote_ip = BPF_CORE_READ(sk, __sk_common.skc_daddr);
  } else {
    bpf_core_read(&remote_ip6, sizeof(remote_ip6), &sk->__sk_common.skc_v6_daddr);
  }

  /* UDP sendmsg with an explicit destination (unconnected socket). */
  if (msg) {
    const struct sockaddr *addr = BPF_CORE_READ(msg, msg_name);
    if (addr) {
      __u16 addr_family = 0;
      if (bpf_probe_read_kernel(&addr_family, sizeof(addr_family), &addr->sa_family) == 0) {
        if (addr_family == COLLECTOR_FAMILY_IPV4 && family == COLLECTOR_FAMILY_IPV4) {
          struct sockaddr_in sin;
          if (bpf_probe_read_kernel(&sin, sizeof(sin), addr) == 0) {
            remote_ip = sin.sin_addr.s_addr;
            remote_port = bswap16(sin.sin_port);
          }
        } else if (addr_family == COLLECTOR_FAMILY_IPV6 && family == COLLECTOR_FAMILY_IPV6) {
          struct sockaddr_in6 sin6;
          if (bpf_probe_read_kernel(&sin6, sizeof(sin6), addr) == 0) {
            bpf_probe_read_kernel(&remote_ip6, sizeof(remote_ip6), &sin6.sin6_addr);
            remote_port = bswap16(sin6.sin6_port);
          }
        }
      }
    }
  }
  if (remote_port == 0) {
    return 0;
  }

  struct collector_raw_event *event = reserve_event(COLLECTOR_EV_NET_CONNECT, COLLECTOR_LOST_NET);
  if (!event) {
    return 0;
  }
  event->family = family;
  event->proto = proto;
  event->direction = 0;
  event->local_port = local_port;
  event->remote_port = remote_port;
  if (family == COLLECTOR_FAMILY_IPV4) {
    event->local_ip = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    event->remote_ip = remote_ip;
  } else {
    bpf_core_read(&event->local_ip6, sizeof(event->local_ip6), &sk->__sk_common.skc_v6_rcv_saddr);
    for (int i = 0; i < 4; i++) {
      event->remote_ip6[i] = remote_ip6[i];
    }
  }
  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("kprobe/tcp_connect")
int on_tcp_connect(struct pt_regs *ctx) {
  struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
  return emit_net_event(sk, 0, COLLECTOR_PROTO_TCP);
}

SEC("kprobe/udp_sendmsg")
int on_udp_sendmsg(struct pt_regs *ctx) {
  struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
  struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
  return emit_net_event(sk, msg, COLLECTOR_PROTO_UDP);
}
