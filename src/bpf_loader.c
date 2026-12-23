#include "bpf/passible.skel.h" // сгенерированный skeleton
#include "event_handler.h"
#include "types.h"
#include <bpf/libbpf.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static struct passible_bpf *skel = NULL;
static volatile sig_atomic_t running = 1;

static void handle_signal(int sig) {
  (void)sig;
  running = 0;
}

static int setup_signals(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handle_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;

  if (sigaction(SIGINT, &sa, NULL) == -1) {
    perror("sigaction(SIGINT)");
    return -1;
  }
  if (sigaction(SIGTERM, &sa, NULL) == -1) {
    perror("sigaction(SIGTERM)");
    return -1;
  }
  return 0;
}

static void print_bpf_error(const char *stage, int err) {
  if (access("/sys/kernel/btf/vmlinux", F_OK) != 0) {
    fprintf(stderr,
            "passible: BTF не найден, CO-RE недоступен. "
            "Требуется ядро >= 5.8 с CONFIG_DEBUG_INFO_BTF=y.\n");
    return;
  }
  if (err == -EPERM || err == -EACCES) {
    fprintf(stderr,
            "passible: недостаточно прав для eBPF (%s). "
            "Запустите с sudo или выдайте cap_bpf/cap_perfmon.\n",
            stage);
    return;
  }
  fprintf(stderr, "passible: failed to %s BPF skeleton: %d (%s)\n", stage, err,
          strerror(-err));
}

int bpf_loader_init(passible_config *conf) {
  if (!conf)
    return EXIT_WITH_ERROR;

  running = 1;
  if (setup_signals() != 0)
    return EXIT_WITH_ERROR;

  /* open -> set rodata -> load: rodata применяется только до загрузки. */
  skel = passible_bpf__open();
  if (!skel) {
    print_bpf_error("open", -errno);
    return EXIT_WITH_ERROR;
  }
  if (skel->rodata) {
    skel->rodata->capture_payload = conf->detection.capture_payload ? 1u : 0u;
  }
  int err = passible_bpf__load(skel);
  if (err) {
    print_bpf_error("load", err);
    passible_bpf__destroy(skel);
    skel = NULL;
    return EXIT_WITH_ERROR;
  }
  err = passible_bpf__attach(skel);
  if (err) {
    print_bpf_error("attach", err);
    passible_bpf__destroy(skel);
    skel = NULL;
    return EXIT_WITH_ERROR;
  }
  return EXIT_OK;
}

int bpf_loader_start_event_loop(void) {
  if (!skel)
    return EXIT_WITH_ERROR;

  struct ring_buffer *rb =
      ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
  if (!rb) {
    fprintf(stderr, "passible: failed to create ring buffer\n");
    return EXIT_WITH_ERROR;
  }

  int status = EXIT_OK;
  while (running) {
    int ret = ring_buffer__poll(rb, 100);
    if (ret < 0) {
      if (ret == -EINTR || errno == EINTR) {
        if (!running)
          break;
        continue;
      }
      fprintf(stderr, "passible: ring_buffer__poll error: %d\n", ret);
      status = EXIT_WITH_ERROR;
      break;
    }
  }

  ring_buffer__free(rb);
  return status;
}

void bpf_loader_destroy(void) {
  if (skel) {
    passible_bpf__destroy(skel);
    skel = NULL;
  }
}
