#include "bpf/passible.skel.h" // сгенерированный skeleton
#include "event_handler.h"
#include "types.h"
#include <asm-generic/errno-base.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/signalfd.h>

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
    perror("sigaction(SIGINT");
    return -1;
  }
  if (sigaction(SIGTERM, &sa, NULL) == -1) {
    perror("sigaction(SIGTERM");
    return -1;
  }
  return 0;
}

int bpf_loader_init(passible_config *conf) {
  if (!conf) return EXIT_WITH_ERROR;
  skel = passible_bpf__open_and_load();
  if (!skel) {
    fprintf(stderr, "Failed to open and load BPF skeleton\n");
    return EXIT_WITH_ERROR;
  }
  if (skel->rodata) {
    skel->rodata->capture_payload = conf->detection.capture_payload ? 1u : 0u;
  }
  int err = passible_bpf__attach(skel);
  if (err) {
    fprintf(stderr, "Failed to attach BPF skeleton\n");
    passible_bpf__destroy(skel);
    skel = NULL;
    return EXIT_WITH_ERROR;
  }

  return EXIT_OK;
}

int bpf_loader_start_event_loop(void) {

  // обработка SIGINT/SIGTERM
  if (setup_signals() != 0) {
    return EXIT_WITH_ERROR;
  }
  // обработка SIGINT/SIGTERM

  struct ring_buffer *rb =
      ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);

  if (!rb) {
    fprintf(stderr, "Failed to create ring buffer\n");
    return EXIT_WITH_ERROR;
  }

  printf("Starting event loop...\n");


  int status = EXIT_OK;
  while (running) {
    int ret = ring_buffer__poll(rb, 100);
    if (ret < 0) {
      if (errno == EINTR || ret == -EINTR) {
        break;
      }
      fprintf(stderr, "ring_buffer__poll error: %d\n", ret);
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
