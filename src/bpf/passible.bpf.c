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
  e->dst_port = dport;
  e->proto = proto;
  e->bytes = bytes;
  e->payload_len = 0;
  e->dst_ip4 = 0;
  __builtin_memset(e->dst_ip6, 0, sizeof(e->dst_ip6));
  __builtin_memset(e->payload, 0, sizeof(e->payload));
  bpf_get_current_comm(&e->comm, sizeof(e->comm));
  return e;
}

static __always_inline void try_capture_udp_payload(struct msghdr *msg,
                                                    struct passible_event *e) {
  if (!capture_payload) return;
  __u8 iter_type = 0;
  if (BPF_CORE_READ_INTO(&iter_type, msg, msg_iter.iter_type) != 0) return;
  if (iter_type != 1) return;
  struct iovec iov = {};
  if (BPF_CORE_READ_USER_INTO(&iov, msg, msg_iter.iov_offset) != 0) return;
  if(!iov.iov_base || !iov.iov_len) return;

  __u32 n = iov.iov_len < MAX_PAYLOAD ? (__u32)iov.iov_len : (__u32)MAX_PAYLOAD;
  if (bpf_probe_read_user(e->payload, n, iov.iov_base) != 0) return;
  e->payload_len = (unsigned char)n;
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_tcp_event(struct trace_event_raw_inet_sock_set_state *ctx) {
  if (ctx->protocol != IPPROTO_TCP)
    return 0;
  if (ctx->newstate != TCP_ESTABLISHED || ctx->oldstate != TCP_CLOSE) {
    return 0;
  }

  struct passible_event *e =
      init_event(IPPROTO_TCP, ctx->family, ctx->dport, 0);
  if (!e) {
    return 0;
  }

  if (ctx->family == AF_INET) { // AF_INET
    __builtin_memcpy(&e->dst_ip4, ctx->daddr, sizeof(e->dst_ip4));
  } else if (ctx->family == AF_INET6) { // AF_INET6
    __builtin_memcpy(e->dst_ip6, ctx->daddr_v6, sizeof(e->dst_ip6));
  }
  bpf_ringbuf_submit(e, 0);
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
      init_event(IPPROTO_UDP, AF_INET, bpf_ntohs(dport_be), len);
  if (!e)
    return 0;
  e->dst_ip4 = daddr;
  try_capture_udp_payload(msg, e);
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
      init_event(IPPROTO_UDP, AF_INET6, bpf_ntohs(dport_be), len);
  if (!e)
    return 0;

  __builtin_memcpy(e->dst_ip6, &daddr6, sizeof(e->dst_ip6));

  try_capture_udp_payload(msg, e);
  bpf_ringbuf_submit(e, 0);
  return 0;
}

char LICENSE[] SEC("license") = "MIT";
