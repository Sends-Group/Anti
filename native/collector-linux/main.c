// SPDX-License-Identifier: MIT
/*
 * antibody collector-linux userspace sidecar (N10)
 *
 * Loads the CO-RE eBPF program, attaches P0 metadata hooks, enriches process
 * snapshots from /proc and writes NDJSON `antibody.collector.v1` to stdout.
 * Output is consumed by the Node `source-linux` plugin, which re-validates
 * every event through the shared Normalizer.
 *
 * Privacy boundary: this program only reads /proc metadata for PIDs and hashes
 * executable files (exe_sha256). It never reads the contents of file.access
 * targets and never captures network payloads or environment values.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "collector.h"
#include "sha256.h"

/* Embedded BPF ELF produced by `ld -r -b binary collector.bpf.o`. */
extern const unsigned char _binary_collector_bpf_o_start[];
extern const unsigned char _binary_collector_bpf_o_end[];

#define COLLECTOR_MIN_KERNEL_MAJOR 5
#define COLLECTOR_MIN_KERNEL_MINOR 8
#define COLLECTOR_P1_DISABLED_REASON "P1 reserved (disabled in V1)"
#define SOURCE_COUNT 5
#define P0_COUNT 3

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int signal_number) {
  (void)signal_number;
  g_stop = 1;
}

static const char *P1_REASON = COLLECTOR_P1_DISABLED_REASON;

struct options {
  char host[128];
  const char *pid_ns_path;
  uint32_t pid_ns_dev;
  uint64_t pid_ns_ino;
  bool pid_ns_set;
  bool file_capture_all;
  uint32_t exclude_pid;
};

struct source_snapshot {
  const char *name;
  const char *state;
  const char *reason;
  uint64_t events_total;
  uint64_t events_lost;
  char last_event_at[32];
};

struct collector_state {
  struct options opts;
  struct bpf_object *obj;
  int lost_map_fd;
  struct source_snapshot sources[SOURCE_COUNT];
  uint64_t lost_total[3];
  uint32_t events_by_source[3];
  char last_event_ts[3][32];
};

static void sanitize_host(const char *input, char out[128]) {
  size_t out_len = 0;
  if (input != NULL) {
    for (size_t i = 0; input[i] != '\0' && out_len < 63; i++) {
      unsigned char ch = (unsigned char)input[i];
      bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
      out[out_len++] = ok ? (char)ch : '-';
    }
  }
  if (out_len == 0) {
    memcpy(out, "host-live-01", 13);
    return;
  }
  if (!((out[0] >= 'a' && out[0] <= 'z') || (out[0] >= 'A' && out[0] <= 'Z') ||
        (out[0] >= '0' && out[0] <= '9'))) {
    memmove(out + 1, out, out_len < 126 ? out_len : 126);
    out[0] = 'h';
    out_len = out_len < 126 ? out_len + 1 : 127;
  }
  if (out_len < 3) {
    out[out_len++] = '0';
    out[out_len++] = '1';
  }
  out[out_len] = '\0';
}

static void json_string(FILE *out, const char *value) {
  fputc('"', out);
  if (value != NULL) {
    for (const unsigned char *p = (const unsigned char *)value; *p != '\0'; p++) {
      switch (*p) {
        case '"': fputs("\\\"", out); break;
        case '\\': fputs("\\\\", out); break;
        case '\b': fputs("\\b", out); break;
        case '\f': fputs("\\f", out); break;
        case '\n': fputs("\\n", out); break;
        case '\r': fputs("\\r", out); break;
        case '\t': fputs("\\t", out); break;
        default:
          if (*p < 0x20) {
            fprintf(out, "\\u%04x", *p);
          } else {
            fputc(*p, out);
          }
      }
    }
  }
  fputc('"', out);
}

static const char *bool_str(bool value) {
  return value ? "true" : "false";
}

static void emit_hello(const struct options *opts, bool process_ok, bool file_ok, bool net_ok) {
  fputs("{\"schema\":\"antibody.collector.v1\",\"type\":\"hello\",\"collector_version\":", stdout);
  json_string(stdout, COLLECTOR_VERSION);
  fputs(",\"host\":", stdout);
  json_string(stdout, opts->host);
  fprintf(stdout,
          ",\"capabilities\":{\"process\":%s,\"file\":%s,\"net\":%s,\"auth\":false,\"persistence\":false},\"pid_namespace\":",
          bool_str(process_ok), bool_str(file_ok), bool_str(net_ok));
  char ns[64];
  if (opts->pid_ns_set) {
    snprintf(ns, sizeof(ns), "%u:%llu", opts->pid_ns_dev, (unsigned long long)opts->pid_ns_ino);
    json_string(stdout, ns);
  } else {
    json_string(stdout, "init");
  }
  fputs("}\n", stdout);
  fflush(stdout);
}

static void emit_health(const struct source_snapshot sources[SOURCE_COUNT]) {
  fputs("{\"schema\":\"antibody.collector.v1\",\"type\":\"health\",\"sources\":[", stdout);
  for (int i = 0; i < SOURCE_COUNT; i++) {
    if (i > 0) fputc(',', stdout);
    fputs("{\"name\":", stdout);
    json_string(stdout, sources[i].name);
    fputs(",\"state\":", stdout);
    json_string(stdout, sources[i].state);
    fputs(",\"reason\":", stdout);
    if (sources[i].reason != NULL) json_string(stdout, sources[i].reason);
    else fputs("null", stdout);
    fprintf(stdout, ",\"events_total\":%llu,\"events_lost\":%llu,\"last_event_at\":",
            (unsigned long long)sources[i].events_total,
            (unsigned long long)sources[i].events_lost);
    if (sources[i].last_event_at[0] != '\0') json_string(stdout, sources[i].last_event_at);
    else fputs("null", stdout);
    fputc('}', stdout);
  }
  fputs("]}\n", stdout);
  fflush(stdout);
}

static void emit_lost(const char *source, uint64_t count, const char *reason) {
  fputs("{\"schema\":\"antibody.collector.v1\",\"type\":\"lost\",\"source\":", stdout);
  json_string(stdout, source);
  fprintf(stdout, ",\"count\":%llu", (unsigned long long)count);
  if (reason != NULL) {
    fputs(",\"reason\":", stdout);
    json_string(stdout, reason);
  }
  fputs("}\n", stdout);
  fflush(stdout);
}

static void emit_error(const char *code, const char *message) {
  fputs("{\"schema\":\"antibody.collector.v1\",\"type\":\"error\",\"code\":", stdout);
  json_string(stdout, code);
  fputs(",\"message\":", stdout);
  json_string(stdout, message);
  fputs("}\n", stdout);
  fflush(stdout);
}

static void init_source_snapshots(struct source_snapshot sources[SOURCE_COUNT],
                                  const char *process_state, const char *process_reason,
                                  const char *file_state, const char *file_reason,
                                  const char *net_state, const char *net_reason) {
  memset(sources, 0, sizeof(struct source_snapshot) * SOURCE_COUNT);
  sources[0].name = "process";
  sources[0].state = process_state;
  sources[0].reason = process_reason;
  sources[1].name = "file";
  sources[1].state = file_state;
  sources[1].reason = file_reason;
  sources[2].name = "net";
  sources[2].state = net_state;
  sources[2].reason = net_reason;
  sources[3].name = "auth";
  sources[3].state = "disabled";
  sources[3].reason = P1_REASON;
  sources[4].name = "persistence";
  sources[4].state = "disabled";
  sources[4].reason = P1_REASON;
}

static void wait_for_stop_signal(void) {
  while (!g_stop) {
    pause();
  }
}

static void report_unavailable_and_wait(const struct options *opts, const char *reason) {
  struct source_snapshot sources[SOURCE_COUNT];
  init_source_snapshots(sources, "unavailable", reason, "unavailable", reason, "unavailable", reason);
  emit_hello(opts, false, false, false);
  emit_health(sources);
  emit_error("E_SOURCE_UNAVAILABLE", reason);
  wait_for_stop_signal();
}

static int parse_release(const char *release, int *major, int *minor, int *patch) {
  if (release == NULL) return 0;
  if (sscanf(release, "%d.%d.%d", major, minor, patch) >= 2) return 1;
  return 0;
}

static bool kernel_supported(const char *release) {
  int major = 0, minor = 0, patch = 0;
  if (!parse_release(release, &major, &minor, &patch)) return false;
  if (major != COLLECTOR_MIN_KERNEL_MAJOR) return major > COLLECTOR_MIN_KERNEL_MAJOR;
  return minor >= COLLECTOR_MIN_KERNEL_MINOR;
}

static bool probe_capabilities(char reason[192]) {
  struct utsname uts;
  if (uname(&uts) != 0) {
    snprintf(reason, 192, "uname_failed:%s", strerror(errno));
    return false;
  }
  if (!kernel_supported(uts.release)) {
    snprintf(reason, 192, "kernel_too_old:%s", uts.release);
    return false;
  }
  if (access("/sys/kernel/btf/vmlinux", R_OK) != 0) {
    snprintf(reason, 192, "no_btf");
    return false;
  }
  FILE *status = fopen("/proc/self/status", "r");
  unsigned long long cap_eff = 0;
  bool found = false;
  if (status != NULL) {
    char line[512];
    while (fgets(line, sizeof(line), status) != NULL) {
      if (strncmp(line, "CapEff:", 7) == 0) {
        cap_eff = strtoull(line + 7, NULL, 16);
        found = true;
        break;
      }
    }
    fclose(status);
  }
  if (found) {
    // Check capabilities even when geteuid() == 0: root in an unprivileged
    // container typically keeps uid 0 while missing CAP_BPF/CAP_PERFMON.
    const unsigned long long cap_bpf = 1ULL << 39;
    const unsigned long long cap_perfmon = 1ULL << 38;
    bool missing_bpf = (cap_eff & cap_bpf) == 0;
    bool missing_perfmon = (cap_eff & cap_perfmon) == 0;
    if (missing_bpf || missing_perfmon) {
      if (missing_bpf && missing_perfmon) {
        snprintf(reason, 192, "missing_capability:CAP_BPF+CAP_PERFMON");
      } else if (missing_bpf) {
        snprintf(reason, 192, "missing_capability:CAP_BPF");
      } else {
        snprintf(reason, 192, "missing_capability:CAP_PERFMON");
      }
      return false;
    }
  } else if (geteuid() != 0) {
    snprintf(reason, 192, "missing_capability:CAP_BPF+CAP_PERFMON");
    return false;
  }
  reason[0] = '\0';
  return true;
}

static bool lookup_pid_namespace(const char *path, uint32_t *dev, uint64_t *ino) {
  struct stat st;
  if (stat(path, &st) != 0) return false;
  *dev = (uint32_t)st.st_dev;
  *ino = (uint64_t)st.st_ino;
  return true;
}

/* ------------------------------------------------------------------------- */
/* Event IDs, timestamps and /proc enrichment                                */
/* ------------------------------------------------------------------------- */

static void format_timestamp_ms(uint64_t epoch_ms, char out[32]) {
  time_t seconds = (time_t)(epoch_ms / 1000ULL);
  struct tm tm;
  gmtime_r(&seconds, &tm);
  snprintf(out, 32, "%04d-%02d-%02dT%02d:%02d:%02d.%03lluZ",
           tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
           tm.tm_hour, tm.tm_min, tm.tm_sec,
           (unsigned long long)(epoch_ms % 1000ULL));
}

static uint64_t g_last_emitted_ms = 0;

static void now_iso8601(char out[32]) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  uint64_t ms = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
  if (g_last_emitted_ms != 0 && ms <= g_last_emitted_ms) ms = g_last_emitted_ms + 1;
  g_last_emitted_ms = ms;
  format_timestamp_ms(ms, out);
}

static void make_ulid(char out[27]) {
  static const char enc[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  uint8_t bytes[16];
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  uint64_t ms = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
  for (int i = 0; i < 6; i++) bytes[i] = (uint8_t)(ms >> (8 * (5 - i)));
  if (getrandom(bytes + 6, 10, 0) != 10) {
    FILE *random_file = fopen("/dev/urandom", "rb");
    if (random_file != NULL) {
      size_t got = fread(bytes + 6, 1, 10, random_file);
      fclose(random_file);
      if (got != 10) memset(bytes + 6, 0x5a, 10);
    } else {
      for (int i = 0; i < 10; i++) bytes[6 + i] = (uint8_t)(rand() & 0xff);
    }
  }
  for (int i = 0; i < 26; i++) {
    int start = i * 5 - 2;
    unsigned int value = 0;
    for (int j = 0; j < 5; j++) {
      int bit = start + j;
      value <<= 1;
      if (bit >= 0 && bit < 128) {
        value |= (bytes[bit >> 3] >> (7 - (bit & 7))) & 1U;
      }
    }
    out[i] = enc[value & 31U];
  }
  out[26] = '\0';
}

struct proc_info {
  uint32_t pid;
  uint32_t ppid;
  uint32_t uid;
  uint64_t start_time_ticks;
  char exe[PATH_MAX];
  char cwd[PATH_MAX];
  char exe_sha256[65];
  int argc;
  char *argv[COLLECTOR_ARGV_MAX];
  char argv_storage[COLLECTOR_CMDLINE_MAX];
};

struct hash_cache_entry {
  bool used;
  char path[PATH_MAX];
  off_t size;
  time_t mtime;
  char hex[65];
};

static struct hash_cache_entry g_hash_cache[16];

static bool sha256_file(const char *path, char hex[65]) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct sha256_ctx ctx;
  sha256_init(&ctx);
  uint8_t buffer[8192];
  for (;;) {
    ssize_t got = read(fd, buffer, sizeof(buffer));
    if (got < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return false;
    }
    if (got == 0) break;
    sha256_update(&ctx, buffer, (size_t)got);
  }
  close(fd);
  uint8_t digest[32];
  sha256_final(&ctx, digest);
  sha256_to_hex(digest, hex);
  return true;
}

static void hash_exe(const char *path, char hex[65]) {
  if (path == NULL || path[0] != '/') {
    // Hash of an empty byte string; never fabricate a path hash.
    struct sha256_ctx ctx;
    uint8_t digest[32];
    sha256_init(&ctx);
    sha256_final(&ctx, digest);
    sha256_to_hex(digest, hex);
    return;
  }
  struct stat st;
  bool has_stat = stat(path, &st) == 0;
  for (int i = 0; i < 16; i++) {
    struct hash_cache_entry *entry = &g_hash_cache[i];
    if (!entry->used) break;
    if (strcmp(entry->path, path) == 0 &&
        (!has_stat || (entry->size == st.st_size && entry->mtime == st.st_mtime))) {
      memcpy(hex, entry->hex, 65);
      return;
    }
  }
  if (sha256_file(path, hex)) {
    for (int i = 0; i < 16; i++) {
      if (!g_hash_cache[i].used) {
        g_hash_cache[i].used = true;
        strncpy(g_hash_cache[i].path, path, sizeof(g_hash_cache[i].path) - 1);
        g_hash_cache[i].size = has_stat ? st.st_size : 0;
        g_hash_cache[i].mtime = has_stat ? st.st_mtime : 0;
        memcpy(g_hash_cache[i].hex, hex, 65);
        break;
      }
    }
    return;
  }
  struct sha256_ctx ctx;
  uint8_t digest[32];
  sha256_init(&ctx);
  sha256_final(&ctx, digest);
  sha256_to_hex(digest, hex);
}

static bool read_proc_stat(uint32_t pid, uint32_t *ppid, uint64_t *start_ticks) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%u/stat", pid);
  FILE *file = fopen(path, "r");
  if (file == NULL) return false;
  char buffer[4096];
  size_t length = fread(buffer, 1, sizeof(buffer) - 1, file);
  fclose(file);
  buffer[length] = '\0';
  char *rparen = strrchr(buffer, ')');
  if (rparen == NULL || rparen[1] == '\0') return false;
  char *cursor = rparen + 1;
  while (*cursor == ' ') cursor++;
  char *save = NULL;
  char *token = strtok_r(cursor, " ", &save);
  int index = 0;
  long long ppid_value = 0;
  unsigned long long start_value = 0;
  bool found_ppid = false;
  bool found_start = false;
  while (token != NULL) {
    if (index == 1) {
      ppid_value = strtoll(token, NULL, 10);
      found_ppid = true;
    } else if (index == 19) {
      start_value = strtoull(token, NULL, 10);
      found_start = true;
      break;
    }
    token = strtok_r(NULL, " ", &save);
    index++;
  }
  if (!found_ppid || !found_start) return false;
  *ppid = ppid_value > 0 ? (uint32_t)ppid_value : 0;
  *start_ticks = (uint64_t)start_value;
  return true;
}

static bool read_link_text(const char *path, char *out, size_t out_size) {
  ssize_t length = readlink(path, out, out_size - 1);
  if (length <= 0) return false;
  out[length] = '\0';
  return true;
}

static void read_proc_argv(pid_t pid, struct proc_info *info) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)pid);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    char buffer[COLLECTOR_CMDLINE_MAX];
    ssize_t total = 0;
    while (total < (ssize_t)sizeof(buffer) - 1) {
      ssize_t got = read(fd, buffer + total, sizeof(buffer) - 1 - (size_t)total);
      if (got <= 0) break;
      total += got;
    }
    close(fd);
    if (total > 0) {
      buffer[total] = '\0';
      size_t used = 0;
      ssize_t offset = 0;
      while (offset < total && info->argc < COLLECTOR_ARGV_MAX) {
        size_t length = strnlen(buffer + offset, (size_t)(total - offset));
        if (length > 0) {
          if (used + length + 1 >= sizeof(info->argv_storage)) break;
          memcpy(info->argv_storage + used, buffer + offset, length);
          info->argv_storage[used + length] = '\0';
          info->argv[info->argc++] = info->argv_storage + used;
          used += length + 1;
        }
        offset += (ssize_t)length + 1;
      }
    }
  }
  if (info->argc == 0) {
    size_t length = strlen(info->exe) + 1;
    if (length < sizeof(info->argv_storage)) {
      memcpy(info->argv_storage, info->exe, length);
      info->argv[0] = info->argv_storage;
      info->argc = 1;
    }
  }
}

static void resolve_relative_path(const char *base, const char *path, char *out, size_t out_size) {
  if (path[0] == '/' || base == NULL || base[0] != '/') {
    snprintf(out, out_size, "%s", path);
    return;
  }
  snprintf(out, out_size, "%s/%s", base, path);
}

static void enrich_process(const struct collector_raw_event *event, struct proc_info *info) {
  memset(info, 0, sizeof(*info));
  info->pid = event->pid;
  info->uid = event->uid;
  info->ppid = event->ppid;
  info->exe[0] = '\0';
  info->cwd[0] = '\0';

  uint32_t candidates[2];
  int candidate_count = 0;
  if (event->pid != 0) candidates[candidate_count++] = event->pid;
  if (event->raw_pid != 0 && event->raw_pid != event->pid) candidates[candidate_count++] = event->raw_pid;

  bool have_stat = false;
  bool have_cwd = false;
  pid_t chosen = 0;
  for (int i = 0; i < candidate_count && chosen == 0; i++) {
    char link[64];
    char buffer[PATH_MAX];
    snprintf(link, sizeof(link), "/proc/%u/exe", candidates[i]);
    if (read_link_text(link, buffer, sizeof(buffer))) {
      chosen = (pid_t)candidates[i];
      snprintf(info->exe, sizeof(info->exe), "%s", buffer);
      break;
    }
    uint32_t ppid = 0;
    uint64_t ticks = 0;
    if (read_proc_stat(candidates[i], &ppid, &ticks)) {
      chosen = (pid_t)candidates[i];
      info->ppid = ppid;
      info->start_time_ticks = ticks;
      have_stat = true;
      break;
    }
  }

  if (chosen != 0) {
    if (!have_stat) {
      uint32_t ppid = 0;
      uint64_t ticks = 0;
      if (read_proc_stat((uint32_t)chosen, &ppid, &ticks)) {
        info->ppid = ppid;
        info->start_time_ticks = ticks;
        have_stat = true;
      }
    }
    char proc_dir[64];
    snprintf(proc_dir, sizeof(proc_dir), "/proc/%d", (int)chosen);
    struct stat proc_stat;
    if (stat(proc_dir, &proc_stat) == 0) info->uid = (uint32_t)proc_stat.st_uid;
    char cwd_link[64];
    snprintf(cwd_link, sizeof(cwd_link), "/proc/%d/cwd", (int)chosen);
    if (read_link_text(cwd_link, info->cwd, sizeof(info->cwd))) have_cwd = true;
    read_proc_argv(chosen, info);
  }

  if (info->cwd[0] == '\0') {
    snprintf(info->cwd, sizeof(info->cwd), "/");
  }
  if (info->exe[0] == '\0') {
    char resolved[PATH_MAX];
    const char *raw = event->path;
    if (raw != NULL && raw[0] != '\0') {
      resolve_relative_path(info->cwd, raw, resolved, sizeof(resolved));
      snprintf(info->exe, sizeof(info->exe), "%s", resolved);
    } else {
      snprintf(info->exe, sizeof(info->exe), "/unknown");
    }
  }
  if (!have_stat && event->start_time_ns != 0) {
    long ticks_per_second = sysconf(_SC_CLK_TCK);
    if (ticks_per_second > 0) {
      info->start_time_ticks = event->start_time_ns / (1000000000ULL / (uint64_t)ticks_per_second);
    }
  }
  if (info->argc == 0) {
    size_t length = strlen(info->exe) + 1;
    if (length < sizeof(info->argv_storage)) {
      memcpy(info->argv_storage, info->exe, length);
      info->argv[0] = info->argv_storage;
      info->argc = 1;
    }
  }
  hash_exe(info->exe, info->exe_sha256);
  (void)have_cwd;
}

static void emit_process_json(FILE *out, const struct proc_info *info) {
  fprintf(out, "{\"pid\":%u,\"ppid\":%u,\"uid\":%u,\"exe\":", info->pid, info->ppid, info->uid);
  json_string(out, info->exe);
  fputs(",\"exe_sha256\":", out);
  json_string(out, info->exe_sha256);
  fputs(",\"argv\":[", out);
  for (int i = 0; i < info->argc; i++) {
    if (i > 0) fputc(',', out);
    json_string(out, info->argv[i]);
  }
  fputs("],\"cwd\":", out);
  json_string(out, info->cwd);
  fprintf(out, ",\"start_time_ticks\":%llu}", (unsigned long long)info->start_time_ticks);
}

static void begin_event(const struct collector_state *state, const char *kind,
                        const struct proc_info *info, char ts_out[32]) {
  char ulid[27];
  char timestamp[32];
  make_ulid(ulid);
  now_iso8601(timestamp);
  if (ts_out != NULL) memcpy(ts_out, timestamp, 32);
  fputs("{\"schema\":\"antibody.collector.v1\",\"type\":\"event\",\"event\":{\"schema\":\"antibody.event.v1\",\"event_id\":", stdout);
  json_string(stdout, ulid);
  fputs(",\"ts\":", stdout);
  json_string(stdout, timestamp);
  fputs(",\"source\":\"live\",\"host\":", stdout);
  json_string(stdout, state->opts.host);
  fputs(",\"collector\":\"collector-linux\",\"kind\":", stdout);
  json_string(stdout, kind);
  fputs(",\"process\":", stdout);
  emit_process_json(stdout, info);
}

static void record_event_stat(struct collector_state *state, int source_idx, const char *timestamp) {
  state->events_by_source[source_idx]++;
  state->sources[source_idx].events_total = state->events_by_source[source_idx];
  snprintf(state->last_event_ts[source_idx], sizeof(state->last_event_ts[source_idx]), "%s", timestamp);
  memcpy(state->sources[source_idx].last_event_at, timestamp, 32);
}

static const char *file_op_name(uint32_t op) {
  switch (op) {
    case COLLECTOR_OP_OPEN: return "open";
    case COLLECTOR_OP_READ: return "read";
    case COLLECTOR_OP_WRITE: return "write";
    case COLLECTOR_OP_RENAME: return "rename";
    case COLLECTOR_OP_UNLINK: return "unlink";
    case COLLECTOR_OP_CHMOD: return "chmod";
    case COLLECTOR_OP_CHOWN: return "chown";
    default: return "open";
  }
}

static void emit_file_flags(FILE *out, uint32_t flags, bool open_event) {
  fputc('[', out);
  bool first = true;
  bool has = false;
  if (open_event) {
    uint32_t access = flags & 3U;
    if (access == 0) { fputs("\"O_RDONLY\"", out); first = false; has = true; }
    else if (access == 1) { fputs("\"O_WRONLY\"", out); first = false; has = true; }
    else if (access == 2) { fputs("\"O_RDWR\"", out); first = false; has = true; }
  }
  if (flags & 0x40U) { if (!first) fputc(',', out); fputs("\"O_CREAT\"", out); first = false; has = true; }
  if (flags & 0x200U) { if (!first) fputc(',', out); fputs("\"O_TRUNC\"", out); first = false; has = true; }
  if (flags & 0x400U) { if (!first) fputc(',', out); fputs("\"O_APPEND\"", out); first = false; has = true; }
  (void)has;
  fputc(']', out);
}

static void emit_file_event(struct collector_state *state, const struct collector_raw_event *event) {
  if (event->path[0] == '\0') return;
  struct proc_info info;
  enrich_process(event, &info);
  char file_path[PATH_MAX];
  resolve_relative_path(info.cwd, event->path, file_path, sizeof(file_path));
  char timestamp[32];
  begin_event(state, "file.access", &info, timestamp);
  fputs(",\"file\":{\"path\":", stdout);
  json_string(stdout, file_path);
  fputs(",\"op\":", stdout);
  json_string(stdout, file_op_name(event->op));
  fputs(",\"flags\":", stdout);
  emit_file_flags(stdout, event->flags, event->op == COLLECTOR_OP_READ || event->op == COLLECTOR_OP_WRITE);
  fputs("}}}\n", stdout);
  fflush(stdout);
  record_event_stat(state, 1, timestamp);
}

static void format_endpoint(int family, uint32_t ipv4, const uint32_t ipv6[4], uint32_t port,
                            char ip[INET6_ADDRSTRLEN], uint32_t *host_port) {
  if (family == COLLECTOR_FAMILY_IPV6) {
    if (inet_ntop(AF_INET6, ipv6, ip, INET6_ADDRSTRLEN) == NULL) {
      snprintf(ip, INET6_ADDRSTRLEN, "::");
    }
  } else {
    if (inet_ntop(AF_INET, &ipv4, ip, INET6_ADDRSTRLEN) == NULL) {
      snprintf(ip, INET6_ADDRSTRLEN, "0.0.0.0");
    }
  }
  *host_port = port;
}

static void emit_net_event(struct collector_state *state, const struct collector_raw_event *event) {
  if (event->remote_port == 0) return;
  struct proc_info info;
  enrich_process(event, &info);
  char local_ip[INET6_ADDRSTRLEN];
  char remote_ip[INET6_ADDRSTRLEN];
  uint32_t local_port = 0;
  uint32_t remote_port = 0;
  format_endpoint((int)event->family, event->local_ip, event->local_ip6, event->local_port,
                  local_ip, &local_port);
  format_endpoint((int)event->family, event->remote_ip, event->remote_ip6, event->remote_port,
                  remote_ip, &remote_port);
  char timestamp[32];
  begin_event(state, "net.connect", &info, timestamp);
  fputs(",\"net\":{\"proto\":", stdout);
  json_string(stdout, event->proto == COLLECTOR_PROTO_UDP ? "udp" : "tcp");
  fputs(",\"local\":{\"ip\":", stdout);
  json_string(stdout, local_ip);
  fprintf(stdout, ",\"port\":%u},\"remote\":{\"ip\":", local_port);
  json_string(stdout, remote_ip);
  fprintf(stdout, ",\"port\":%u},\"direction\":", remote_port);
  json_string(stdout, event->direction == 1 ? "inbound" : "outbound");
  fputs("}}}\n", stdout);
  fflush(stdout);
  record_event_stat(state, 2, timestamp);
}

static void emit_process_event(struct collector_state *state, const struct collector_raw_event *event) {
  struct proc_info info;
  enrich_process(event, &info);
  /* The exec tracepoint filename is the authoritative executable path; prefer
   * it over /proc/<pid>/exe (which may be a compat loader/emulator symlink and
   * disappears quickly for short-lived processes). */
  if (event->path[0] != '\0') {
    char resolved[PATH_MAX];
    resolve_relative_path(info.cwd, event->path, resolved, sizeof(resolved));
    snprintf(info.exe, sizeof(info.exe), "%s", resolved);
    hash_exe(info.exe, info.exe_sha256);
    if (info.argc == 0 || strcmp(info.argv[0], info.exe) != 0) {
      if (info.argc == 0) {
        size_t length = strlen(info.exe) + 1;
        if (length < sizeof(info.argv_storage)) {
          memcpy(info.argv_storage, info.exe, length);
          info.argv[0] = info.argv_storage;
          info.argc = 1;
        }
      }
    }
  }
  char timestamp[32];
  begin_event(state, "process.exec", &info, timestamp);
  fputs("}}\n", stdout);
  fflush(stdout);
  record_event_stat(state, 0, timestamp);
}

static int handle_ring_event(void *raw_state, void *data, size_t size) {
  struct collector_state *state = (struct collector_state *)raw_state;
  if (size < sizeof(struct collector_raw_event)) return 0;
  const struct collector_raw_event *event = (const struct collector_raw_event *)data;
  switch (event->type) {
    case COLLECTOR_EV_PROCESS_EXEC: emit_process_event(state, event); break;
    case COLLECTOR_EV_FILE_ACCESS: emit_file_event(state, event); break;
    case COLLECTOR_EV_NET_CONNECT: emit_net_event(state, event); break;
    default: break;
  }
  return 0;
}

/* ------------------------------------------------------------------------- */
/* Attach / cleanup                                                          */
/* ------------------------------------------------------------------------- */

struct collector_links {
  struct bpf_link *process;
  struct bpf_link *file[5];
  int file_count;
  struct bpf_link *tcp;
  struct bpf_link *udp;
};

static struct bpf_program *find_program(struct bpf_object *obj, const char *name) {
  struct bpf_program *program = bpf_object__find_program_by_name(obj, name);
  if (program == NULL || libbpf_get_error(program) != 0) return NULL;
  return program;
}

static struct bpf_link *attach_tracepoint_program(const struct bpf_program *program,
                                                  const char *category, const char *name) {
  if (program == NULL) return NULL;
  struct bpf_link *link = bpf_program__attach_tracepoint(program, category, name);
  if (link == NULL || libbpf_get_error(link) != 0) return NULL;
  return link;
}

static struct bpf_link *attach_kprobe_program(const struct bpf_program *program, const char *function) {
  if (program == NULL) return NULL;
  struct bpf_link *link = bpf_program__attach_kprobe(program, false, function);
  if (link == NULL || libbpf_get_error(link) != 0) return NULL;
  return link;
}

static void destroy_links(struct collector_links *links) {
  if (links->process != NULL) bpf_link__destroy(links->process);
  for (int i = 0; i < 5; i++) {
    if (links->file[i] != NULL) bpf_link__destroy(links->file[i]);
  }
  if (links->tcp != NULL) bpf_link__destroy(links->tcp);
  if (links->udp != NULL) bpf_link__destroy(links->udp);
  memset(links, 0, sizeof(*links));
}

static void attach_programs(struct collector_state *state, struct collector_links *links,
                            bool *process_ok, bool *file_ok, bool *net_ok,
                            char process_reason[128], char file_reason[160], char net_reason[128]) {
  struct bpf_object *obj = state->obj;
  *process_ok = false;
  *file_ok = false;
  *net_ok = false;
  process_reason[0] = '\0';
  file_reason[0] = '\0';
  net_reason[0] = '\0';

  links->process = attach_tracepoint_program(find_program(obj, "on_sched_process_exec"),
                                             "sched", "sched_process_exec");
  if (links->process != NULL) {
    *process_ok = true;
  } else {
    snprintf(process_reason, 128, "attach_failed:sched_process_exec");
  }

  struct {
    const char *program_name;
    const char *label;
    const char *tracepoint;
  } file_programs[5] = {
    { "on_openat", "on_openat", "sys_enter_openat" },
    { "on_unlinkat", "on_unlinkat", "sys_enter_unlinkat" },
    { "on_renameat2", "on_renameat2", "sys_enter_renameat2" },
    { "on_fchmodat", "on_fchmodat", "sys_enter_fchmodat" },
    { "on_fchownat", "on_fchownat", "sys_enter_fchownat" },
  };
  char failed_file_names[128] = "";
  for (int i = 0; i < 5; i++) {
    links->file[i] = attach_tracepoint_program(find_program(obj, file_programs[i].program_name),
                                               "syscalls", file_programs[i].tracepoint);
    if (links->file[i] != NULL) {
      links->file_count++;
    } else if (failed_file_names[0] == '\0') {
      snprintf(failed_file_names, sizeof(failed_file_names), "%s", file_programs[i].label);
    } else if (strlen(failed_file_names) + strlen(file_programs[i].label) + 2 < sizeof(failed_file_names)) {
      strncat(failed_file_names, ",", sizeof(failed_file_names) - strlen(failed_file_names) - 1);
      strncat(failed_file_names, file_programs[i].label, sizeof(failed_file_names) - strlen(failed_file_names) - 1);
    }
  }
  if (links->file_count > 0) *file_ok = true;
  if (links->file_count < 5) {
    if (links->file_count == 0) {
      snprintf(file_reason, 160, "attach_failed:%s", failed_file_names[0] != '\0' ? failed_file_names : "file_tracepoints");
    } else {
      snprintf(file_reason, 160, "attach_partial_failed:%s", failed_file_names);
    }
  }

  links->tcp = attach_kprobe_program(find_program(obj, "on_tcp_connect"), "tcp_connect");
  links->udp = attach_kprobe_program(find_program(obj, "on_udp_sendmsg"), "udp_sendmsg");
  if (links->tcp != NULL || links->udp != NULL) *net_ok = true;
  if (links->tcp == NULL && links->udp == NULL) {
    snprintf(net_reason, 128, "attach_failed:tcp_connect+udp_sendmsg");
  } else if (links->tcp == NULL) {
    snprintf(net_reason, 128, "attach_partial_failed:udp_sendmsg");
  } else if (links->udp == NULL) {
    snprintf(net_reason, 128, "attach_partial_failed:tcp_connect");
  }
}

static void poll_lost_counters(struct collector_state *state, uint64_t last_seen[3], int cpu_count) {
  if (cpu_count <= 0 || state->lost_map_fd < 0) return;
  uint64_t *values = (uint64_t *)calloc((size_t)cpu_count, sizeof(uint64_t));
  if (values == NULL) return;
  static const char *names[3] = { "process", "file", "net" };
  for (uint32_t key = 0; key < 3; key++) {
    memset(values, 0, (size_t)cpu_count * sizeof(uint64_t));
    if (bpf_map_lookup_elem(state->lost_map_fd, &key, values) != 0) continue;
    uint64_t total = 0;
    for (int i = 0; i < cpu_count; i++) total += values[i];
    if (total > last_seen[key]) {
      uint64_t delta = total - last_seen[key];
      last_seen[key] = total;
      state->lost_total[key] = total;
      state->sources[key].events_lost = total;
      emit_lost(names[key], delta, "ringbuf backpressure");
    }
  }
  free(values);
}

/* ------------------------------------------------------------------------- */
/* CLI                                                                       */
/* ------------------------------------------------------------------------- */

static void print_usage(FILE *out) {
  fputs(
    "Usage: collector-linux [options]\n"
    "  --stdio                     emit antibody.collector.v1 NDJSON on stdout (default)\n"
    "  --file-capture default|all  file metadata filter (default: writes/perms + sensitive opens)\n"
    "  --pid-ns <dev>:<ino>        target PID namespace from stat(/proc/<pid>/ns/pid)\n"
    "  --pid-ns-path <path>        path to stat for the target PID namespace (default /proc/self/ns/pid)\n"
    "  --host <name>               host label emitted in hello/events\n"
    "  --exclude-pid <pid>         exclude a managing process (agent) and the sidecar itself\n"
    "  --version                   print collector version\n"
    "  --help                      show this help\n",
    out);
}

static bool parse_pid_ns_arg(const char *value, uint32_t *dev, uint64_t *ino) {
  const char *colon = strchr(value, ':');
  if (colon == NULL) return false;
  char dev_buf[32];
  size_t dev_len = (size_t)(colon - value);
  if (dev_len == 0 || dev_len >= sizeof(dev_buf)) return false;
  memcpy(dev_buf, value, dev_len);
  dev_buf[dev_len] = '\0';
  unsigned long long parsed_dev = strtoull(dev_buf, NULL, 0);
  unsigned long long parsed_ino = strtoull(colon + 1, NULL, 0);
  if (parsed_dev == 0 || parsed_ino == 0) return false;
  *dev = (uint32_t)parsed_dev;
  *ino = (uint64_t)parsed_ino;
  return true;
}

int main(int argc, char **argv) {
  struct options opts;
  memset(&opts, 0, sizeof(opts));
  char raw_host[256] = "";
  if (gethostname(raw_host, sizeof(raw_host) - 1) != 0) raw_host[0] = '\0';
  sanitize_host(raw_host, opts.host);
  opts.pid_ns_path = "/proc/self/ns/pid";

  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
      print_usage(stdout);
      return 0;
    }
    if (strcmp(arg, "--version") == 0) {
      printf("collector-linux %s\n", COLLECTOR_VERSION);
      return 0;
    }
    if (strcmp(arg, "--stdio") == 0) {
      continue;
    }
    if (strcmp(arg, "--file-capture") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "collector-linux: --file-capture requires a value\n");
        return 2;
      }
      const char *value = argv[++i];
      if (strcmp(value, "all") == 0) {
        opts.file_capture_all = true;
      } else if (strcmp(value, "default") == 0) {
        opts.file_capture_all = false;
      } else {
        fprintf(stderr, "collector-linux: invalid --file-capture value: %s\n", value);
        return 2;
      }
      continue;
    }
    if (strcmp(arg, "--pid-ns") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "collector-linux: --pid-ns requires <dev>:<ino>\n");
        return 2;
      }
      if (!parse_pid_ns_arg(argv[++i], &opts.pid_ns_dev, &opts.pid_ns_ino)) {
        fprintf(stderr, "collector-linux: invalid --pid-ns value (expected <dev>:<ino>)\n");
        return 2;
      }
      opts.pid_ns_set = true;
      continue;
    }
    if (strcmp(arg, "--pid-ns-path") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "collector-linux: --pid-ns-path requires a path\n");
        return 2;
      }
      opts.pid_ns_path = argv[++i];
      continue;
    }
    if (strcmp(arg, "--exclude-pid") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "collector-linux: --exclude-pid requires a PID\n");
        return 2;
      }
      unsigned long long parsed = strtoull(argv[++i], NULL, 10);
      if (parsed > 1 && parsed <= 0xffffffffULL) opts.exclude_pid = (uint32_t)parsed;
      continue;
    }
    if (strcmp(arg, "--host") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "collector-linux: --host requires a value\n");
        return 2;
      }
      sanitize_host(argv[++i], opts.host);
      continue;
    }
    fprintf(stderr, "collector-linux: unknown argument: %s\n", arg);
    return 2;
  }

  if (!opts.pid_ns_set && opts.pid_ns_path != NULL) {
    if (lookup_pid_namespace(opts.pid_ns_path, &opts.pid_ns_dev, &opts.pid_ns_ino)) {
      opts.pid_ns_set = true;
    }
  }

  struct sigaction signal_action;
  memset(&signal_action, 0, sizeof(signal_action));
  signal_action.sa_handler = handle_signal;
  sigemptyset(&signal_action.sa_mask);
  sigaction(SIGTERM, &signal_action, NULL);
  sigaction(SIGINT, &signal_action, NULL);
  signal(SIGPIPE, SIG_IGN);

  char reason[192];
  if (!probe_capabilities(reason)) {
    report_unavailable_and_wait(&opts, reason);
    return 0;
  }

  struct collector_state state;
  memset(&state, 0, sizeof(state));
  state.opts = opts;
  state.lost_map_fd = -1;
  init_source_snapshots(state.sources, "unavailable", "not_started", "unavailable", "not_started",
                        "unavailable", "not_started");

  size_t image_size = (size_t)(_binary_collector_bpf_o_end - _binary_collector_bpf_o_start);
  void *bpf_image = malloc(image_size > 0 ? image_size : 1);
  if (bpf_image == NULL) {
    report_unavailable_and_wait(&opts, "bpf_image_alloc_failed:ENOMEM");
    return 0;
  }
  memcpy(bpf_image, _binary_collector_bpf_o_start, image_size);

  struct bpf_object *obj = bpf_object__open_mem(bpf_image, image_size, NULL);
  long open_error = obj == NULL ? -errno : libbpf_get_error(obj);
  if (open_error != 0) {
    if (obj != NULL && libbpf_get_error(obj) == 0) bpf_object__close(obj);
    snprintf(reason, sizeof(reason), "bpf_open_failed:%s", strerror((int)(open_error < 0 ? -open_error : open_error)));
    free(bpf_image);
    report_unavailable_and_wait(&opts, reason);
    return 0;
  }
  state.obj = obj;

  int load_status = bpf_object__load(obj);
  if (load_status != 0) {
    int saved_errno = load_status < 0 ? -load_status : errno;
    snprintf(reason, sizeof(reason), "bpf_load_failed:%s", strerror(saved_errno != 0 ? saved_errno : EINVAL));
    bpf_object__close(obj);
    free(bpf_image);
    report_unavailable_and_wait(&opts, reason);
    return 0;
  }

  struct bpf_map *events_map = bpf_object__find_map_by_name(obj, "events");
  struct bpf_map *lost_map = bpf_object__find_map_by_name(obj, "lost_counts");
  struct bpf_map *config_map = bpf_object__find_map_by_name(obj, "config");
  if (events_map == NULL || libbpf_get_error(events_map) != 0 ||
      lost_map == NULL || libbpf_get_error(lost_map) != 0 ||
      config_map == NULL || libbpf_get_error(config_map) != 0) {
    bpf_object__close(obj);
    free(bpf_image);
    report_unavailable_and_wait(&opts, "bpf_map_missing:events/lost_counts/config");
    return 0;
  }
  state.lost_map_fd = bpf_map__fd(lost_map);

  struct collector_config config;
  memset(&config, 0, sizeof(config));
  config.file_capture_all = opts.file_capture_all ? 1U : 0U;
  config.pid_ns_dev = opts.pid_ns_set ? opts.pid_ns_dev : 0U;
  config.pid_ns_ino = opts.pid_ns_set ? opts.pid_ns_ino : 0ULL;
  config.exclude_pid1 = opts.exclude_pid;
  config.exclude_pid2 = (uint32_t)getpid();
  uint32_t config_key = 0;
  if (bpf_map_update_elem(bpf_map__fd(config_map), &config_key, &config, BPF_ANY) != 0) {
    int saved_errno = errno;
    snprintf(reason, sizeof(reason), "config_update_failed:%s", strerror(saved_errno));
    bpf_object__close(obj);
    free(bpf_image);
    report_unavailable_and_wait(&opts, reason);
    return 0;
  }

  struct collector_links links;
  memset(&links, 0, sizeof(links));
  bool process_ok = false;
  bool file_ok = false;
  bool net_ok = false;
  char process_reason[128];
  char file_reason[160];
  char net_reason[128];
  attach_programs(&state, &links, &process_ok, &file_ok, &net_ok,
                  process_reason, file_reason, net_reason);

  init_source_snapshots(state.sources,
                        process_ok ? (process_reason[0] != '\0' ? "degraded" : "available") : "unavailable",
                        process_ok ? (process_reason[0] != '\0' ? process_reason : NULL) : process_reason,
                        file_ok ? (file_reason[0] != '\0' ? "degraded" : "available") : "unavailable",
                        file_ok ? (file_reason[0] != '\0' ? file_reason : NULL) : file_reason,
                        net_ok ? (net_reason[0] != '\0' ? "degraded" : "available") : "unavailable",
                        net_ok ? (net_reason[0] != '\0' ? net_reason : NULL) : net_reason);

  struct ring_buffer *ring = ring_buffer__new(bpf_map__fd(events_map), handle_ring_event, &state, NULL);
  if (ring == NULL || libbpf_get_error(ring) != 0) {
    int saved_errno = errno;
    snprintf(reason, sizeof(reason), "ringbuf_create_failed:%s", strerror(saved_errno));
    destroy_links(&links);
    bpf_object__close(obj);
    free(bpf_image);
    report_unavailable_and_wait(&opts, reason);
    return 0;
  }

  emit_hello(&opts, process_ok, file_ok, net_ok);
  emit_health(state.sources);

  int cpu_count = libbpf_num_possible_cpus();
  uint64_t last_seen[3] = { 0, 0, 0 };
  while (!g_stop) {
    int poll_status = ring_buffer__poll(ring, 200);
    if (poll_status < 0 && poll_status != -EINTR) {
      emit_error("E_COLLECTOR_POLL", strerror(-poll_status));
    }
    poll_lost_counters(&state, last_seen, cpu_count);
  }

  ring_buffer__free(ring);
  destroy_links(&links);
  bpf_object__close(obj);
  free(bpf_image);
  return 0;
}
