#ifndef ANTIBODY_COLLECTOR_H
#define ANTIBODY_COLLECTOR_H

/*
 * Shared raw-event layout between the eBPF CO-RE collector program and the
 * userspace sidecar (N10). All fields are fixed-width so both sides agree on
 * the ring-buffer ABI; userspace enriches PID metadata from /proc and emits
 * `antibody.event.v1` objects wrapped in `antibody.collector.v1`.
 *
 * Metadata only: no file contents, payload bytes, environment values or
 * credential material ever enter this struct.
 */

#define COLLECTOR_VERSION "0.1.0"
#define COLLECTOR_PATH_MAX 256
#define COLLECTOR_ARGV_MAX 32
#define COLLECTOR_CMDLINE_MAX 4096

/* LOC values are literal ASCII codes multiplied/combined below. */
#define COLLECTOR_EV_PROCESS_EXEC 1
#define COLLECTOR_EV_FILE_ACCESS 2
#define COLLECTOR_EV_NET_CONNECT 3

#define COLLECTOR_OP_OPEN 1
#define COLLECTOR_OP_READ 2
#define COLLECTOR_OP_WRITE 3
#define COLLECTOR_OP_RENAME 4
#define COLLECTOR_OP_UNLINK 5
#define COLLECTOR_OP_CHMOD 6
#define COLLECTOR_OP_CHOWN 7

#define COLLECTOR_LOST_PROCESS 0
#define COLLECTOR_LOST_FILE 1
#define COLLECTOR_LOST_NET 2
#define COLLECTOR_LOST_SOURCES 3

struct collector_config {
  __u32 file_capture_all;
  __u32 pid_ns_dev;
  __u64 pid_ns_ino;
  __u32 exclude_pid1; /* managing agent PID (passed by source-linux) */
  __u32 exclude_pid2; /* collector sidecar's own PID */
};

#define COLLECTOR_FAMILY_IPV4 2
#define COLLECTOR_FAMILY_IPV6 10
#define COLLECTOR_PROTO_TCP 6
#define COLLECTOR_PROTO_UDP 17

struct collector_raw_event {
  __u64 ts_ns;
  __u64 start_time_ns;
  __u32 type;
  __u32 op;
  /* Process/tgid as seen in the target PID namespace (fallback: current ns). */
  __u32 pid;
  /* Raw tgid in the helper's active PID namespace (for /proc fallback). */
  __u32 raw_pid;
  __u32 ppid;
  __u32 uid;
  __u32 flags;
  __u32 family;
  __u32 local_ip;      /* IPv4 network byte order */
  __u32 remote_ip;     /* IPv4 network byte order */
  __u32 local_ip6[4];  /* IPv6 raw 16 bytes in network order */
  __u32 remote_ip6[4]; /* IPv6 raw 16 bytes in network order */
  __u32 local_port;    /* host byte order */
  __u32 remote_port;   /* host byte order */
  __u32 proto;
  __u32 direction;     /* 0 outbound, 1 inbound */
  char path[COLLECTOR_PATH_MAX];
};

#endif /* ANTIBODY_COLLECTOR_H */
