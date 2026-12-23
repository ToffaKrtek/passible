#ifndef PASSIBLE_EVENT_H
#define PASSIBLE_EVENT_H

#define TASK_COMM_LEN 16
#define MAX_PAYLOAD 128
#define PASSIBLE_EVENT_SCHEMA_VERSION 3

struct passible_event {
  unsigned long long timestamp_ns; /* CLOCK_MONOTONIC (bpf_ktime_get_ns) */
  unsigned int pid;
  unsigned int uid;
  unsigned short family;
  unsigned char schema_version;
  unsigned int dst_ip4;
  unsigned char dst_ip6[16];
  unsigned short dst_port; /* network byte order */
  unsigned short proto;
  unsigned long long bytes;
  char comm[TASK_COMM_LEN];
  unsigned char payload[MAX_PAYLOAD];
  unsigned char payload_len;
};

#endif // !PASSIBLE_EVENT_H
