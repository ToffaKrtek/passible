#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <string.h>
#include <sys/cdefs.h>

#include "event.h"

#define AF_INET 2
#define AF_INET6 10

struct passible_flow_stats {
  __u64 first_ts_ns;
  __u64 last_ts_ns;
  __u64 tx_bytes;
  __u64 rx_bytes;
  __u32 tx_packets;
  __u32 rx_packets;
  __u32 pid;
  __u32 uid;
  __u16 family;
  __u16 dport; /* network byte order */
  __u32 daddr4;
  __u8 daddr6[16];
  __u8 comm[TASK_COMM_LEN];
  __u8 proto;
  __u8 payload_len;
  __u8 payload[MAX_PAYLOAD];
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, __u64);
  __type(value, struct passible_flow_stats);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} flows SEC(".maps");

const volatile __u32 capture_payload = 0;

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 24);
} rb SEC(".maps");

static __always_inline struct passible_event *
init_event(__u8 proto, __u16 family, __u16 dport, __u64 bytes) {
  struct passible_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
  if (!e)
    return NULL;
  e->timestamp_ns = bpf_ktime_get_ns();
  e->pid = bpf_get_current_pid_tgid() >> 32;
  e->uid = bpf_get_current_uid_gid();
  e->schema_version = PASSIBLE_EVENT_SCHEMA_VERSION;
  e->family = family;
  e->dst_port = dport; /* network byte order */
  e->proto = proto;
  e->bytes = bytes;
  e->payload_len = 0;
  e->dst_ip4 = 0;
  __builtin_memset(e->dst_ip6, 0, sizeof(e->dst_ip6));
  __builtin_memset(e->payload, 0, sizeof(e->payload));
  bpf_get_current_comm(&e->comm, sizeof(e->comm));
  return e;
}

/* Копирует до MAX_PAYLOAD байт из msg_iter (пользовательский буфер). */
static __always_inline void capture_payload_from_msg(struct msghdr *msg,
                                                     __u8 *dst,
                                                     __u8 *dst_len) {
  if (!capture_payload)
    return;
  __u8 iter_type = 0;
  if (BPF_CORE_READ_INTO(&iter_type, msg, msg_iter.iter_type) != 0)
    return;
  const void *ubuf = NULL;
  __u64 len = 0;
  if (iter_type == ITER_IOVEC) {
    struct iovec *iov_ptr = NULL;
    if (BPF_CORE_READ_INTO(&iov_ptr, msg, msg_iter.__iov) != 0)
      return;
    if (!iov_ptr)
      return;
    struct iovec iov = {};
    if (bpf_probe_read_kernel(&iov, sizeof(iov), iov_ptr) != 0)
      return;
    ubuf = iov.iov_base;
    len = iov.iov_len;
  } else if (iter_type == ITER_UBUF) {
    ubuf = BPF_CORE_READ(msg, msg_iter.ubuf);
    len = BPF_CORE_READ(msg, msg_iter.count);
  } else {
    return;
  }

  if (!ubuf || !len)
    return;

  __u32 n = len < MAX_PAYLOAD ? (__u32)len : (__u32)MAX_PAYLOAD;
  if (bpf_probe_read_user(dst, n, ubuf) != 0)
    return;
  *dst_len = (unsigned char)n;
}

static __always_inline struct passible_flow_stats *
init_flow_stats(struct sock *sk) {
  __u64 key = (__u64)sk;
  struct passible_flow_stats *f = bpf_map_lookup_elem(&flows, &key);
  if (f)
    return f;

  struct passible_flow_stats init = {};
  init.first_ts_ns = bpf_ktime_get_ns();
  init.last_ts_ns = init.first_ts_ns;
  init.pid = bpf_get_current_pid_tgid() >> 32;
  init.uid = bpf_get_current_uid_gid();
  init.family = BPF_CORE_READ(sk, __sk_common.skc_family);
  init.dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
  if (init.family == AF_INET) {
    init.daddr4 = BPF_CORE_READ(sk, __sk_common.skc_daddr);
  } else {
    BPF_CORE_READ_INTO(&init.daddr6, sk,
                       __sk_common.skc_v6_daddr.in6_u.u6_addr8);
  }
  bpf_get_current_comm(&init.comm, sizeof(init.comm));
  init.proto = IPPROTO_TCP;
  if (bpf_map_update_elem(&flows, &key, &init, BPF_NOEXIST) != 0) {
    return bpf_map_lookup_elem(&flows, &key);
  }
  return bpf_map_lookup_elem(&flows, &key);
}

/* Создаёт запись потока по данным tracepoint ESTABLISHED, чтобы close
 * всегда мог отправить событие и у него были pid/comm/uid инициатора. */
static __always_inline void ensure_flow_from_ctx(
    struct trace_event_raw_inet_sock_set_state *ctx) {
  __u64 key = (__u64)ctx->skaddr;
  if (bpf_map_lookup_elem(&flows, &key))
    return;

  struct passible_flow_stats init = {};
  init.first_ts_ns = bpf_ktime_get_ns();
  init.last_ts_ns = init.first_ts_ns;
  init.pid = bpf_get_current_pid_tgid() >> 32;
  init.uid = bpf_get_current_uid_gid();
  init.family = ctx->family;
  init.dport = ctx->dport;
  if (ctx->family == AF_INET) {
    __builtin_memcpy(&init.daddr4, ctx->daddr, sizeof(init.daddr4));
  } else if (ctx->family == AF_INET6) {
    __builtin_memcpy(init.daddr6, ctx->daddr_v6, sizeof(init.daddr6));
  }
  bpf_get_current_comm(&init.comm, sizeof(init.comm));
  init.proto = IPPROTO_TCP;
  bpf_map_update_elem(&flows, &key, &init, BPF_NOEXIST);
}

SEC("fentry/tcp_sendmsg")
int BPF_PROG(handle_tcp_send, struct sock *sk, struct msghdr *msg,
             size_t size) {
  struct passible_flow_stats *f = init_flow_stats(sk);
  if (!f)
    return 0;
  f->last_ts_ns = bpf_ktime_get_ns();
  f->tx_bytes += size;
  f->tx_packets += 1;
  if (capture_payload && f->payload_len == 0) {
    __u8 len = 0;
    capture_payload_from_msg(msg, f->payload, &len);
    f->payload_len = len;
  }
  return 0;
}

SEC("fentry/tcp_recvmsg")
int BPF_PROG(handle_tcp_recv, struct sock *sk, struct msghdr *msg,
             size_t size) {
  (void)msg;
  struct passible_flow_stats *f = init_flow_stats(sk);
  if (!f)
    return 0;
  f->last_ts_ns = bpf_ktime_get_ns();
  f->rx_bytes += size;
  f->rx_packets += 1;
  return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_tcp_event(struct trace_event_raw_inet_sock_set_state *ctx) {
  if (ctx->protocol != IPPROTO_TCP)
    return 0;
  if (ctx->newstate != TCP_ESTABLISHED || ctx->oldstate != TCP_CLOSE)
    return 0;
  ensure_flow_from_ctx(ctx);
  return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_tcp_close(struct trace_event_raw_inet_sock_set_state *ctx) {
  if (ctx->protocol != IPPROTO_TCP)
    return 0;
  if (ctx->newstate != TCP_CLOSE)
    return 0;
  __u64 key = (__u64)ctx->skaddr;
  struct passible_flow_stats *f = bpf_map_lookup_elem(&flows, &key);
  if (!f)
    return 0;

  struct passible_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
  if (!e)
    return 0;

  e->timestamp_ns = f->last_ts_ns;
  e->pid = f->pid;
  e->uid = f->uid;
  e->family = f->family;
  e->dst_port = f->dport; /* network byte order */
  e->dst_ip4 = f->daddr4;
  __builtin_memcpy(e->dst_ip6, f->daddr6, sizeof(e->dst_ip6));
  e->proto = f->proto;
  e->bytes = f->tx_bytes + f->rx_bytes;
  e->schema_version = PASSIBLE_EVENT_SCHEMA_VERSION;
  e->payload_len = f->payload_len;
  __builtin_memcpy(e->payload, f->payload, MAX_PAYLOAD);
  __builtin_memcpy(e->comm, f->comm, TASK_COMM_LEN);
  bpf_ringbuf_submit(e, 0);
  bpf_map_delete_elem(&flows, &key);
  return 0;
}

SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(handle_udp_v4, struct sock *sk, struct msghdr *msg, size_t len) {
  __u32 daddr = 0;
  __be16 dport_be = 0;

  struct sockaddr_in *usin = BPF_CORE_READ(msg, msg_name);
  if (usin) {
    BPF_CORE_READ_INTO(&daddr, usin, sin_addr.s_addr);
    BPF_CORE_READ_INTO(&dport_be, usin, sin_port);
  } else {
    BPF_CORE_READ_INTO(&daddr, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&dport_be, sk, __sk_common.skc_dport);
  }

  if (daddr == 0 || dport_be == 0)
    return 0;

  struct passible_event *e =
      init_event(IPPROTO_UDP, AF_INET, dport_be, len);
  if (!e)
    return 0;
  e->dst_ip4 = daddr;
  capture_payload_from_msg(msg, e->payload, &e->payload_len);
  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("kprobe/udpv6_sendmsg")
int BPF_KPROBE(handle_udp_v6, struct sock *sk, struct msghdr *msg, size_t len) {
  struct in6_addr daddr6 = {};
  __be16 dport_be = 0;

  struct sockaddr_in6 *usin6 = BPF_CORE_READ(msg, msg_name);
  if (usin6) {
    __u16 family = BPF_CORE_READ(usin6, sin6_family);
    if (family == AF_INET)
      return 0;
    BPF_CORE_READ_INTO(&daddr6, usin6, sin6_addr);
    BPF_CORE_READ_INTO(&dport_be, usin6, sin6_port);
  } else {
    BPF_CORE_READ_INTO(&daddr6, sk, __sk_common.skc_v6_daddr);
    BPF_CORE_READ_INTO(&dport_be, sk, __sk_common.skc_dport);
  }
  if (dport_be == 0)
    return 0;

  struct passible_event *e =
      init_event(IPPROTO_UDP, AF_INET6, dport_be, len);
  if (!e)
    return 0;

  __builtin_memcpy(e->dst_ip6, &daddr6, sizeof(e->dst_ip6));

  capture_payload_from_msg(msg, e->payload, &e->payload_len);
  bpf_ringbuf_submit(e, 0);
  return 0;
}

/* GPL-compatible: BPF_CORE_READ uses GPL-only helpers (bpf_probe_read_kernel). */
char LICENSE[] SEC("license") = "Dual MIT/GPL";
