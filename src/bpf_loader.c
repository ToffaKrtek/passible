#include "bpf/passible.skel.h" // сгенерированный skeleton
#include "error.h"
#include "event_handler.h"
#include "logging.h"
#include "types.h"
#include <bpf/libbpf.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static struct passible_bpf *skel = NULL;
static volatile sig_atomic_t running = 1;
static volatile sig_atomic_t rotate_requested = 0;

static int libbpf_print_cb(enum libbpf_print_level level, const char *fmt,
                           va_list args) {
  if (level == LIBBPF_DEBUG)
    return 0;
  const char *prefix = (level == LIBBPF_WARN) ? "passible: warning: libbpf: "
                                              : "passible: error: libbpf: ";
  fputs(prefix, stderr);
  vfprintf(stderr, fmt, args);
  return 0;
}

void bpf_loader_libbpf_setup(void) { libbpf_set_print(libbpf_print_cb); }

static void handle_signal(int sig) {
  if (sig == SIGHUP) {
    rotate_requested = 1;
    return;
  }
  running = 0;
}

static int setup_signals(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handle_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;

  static const int signals[] = {SIGINT, SIGTERM, SIGHUP};
  for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
    if (sigaction(signals[i], &sa, NULL) == -1) {
      int err = errno;
      passible_err("не удалось установить обработчик сигнала %d: %s",
                   signals[i], passible_strerror(err));
      return EXIT_WITH_ERROR;
    }
  }
  return 0;
}

static int print_bpf_error(const char *stage, int err) {
  if (access(PASSIBLE_BTF_PATH, R_OK) != 0) {
    passible_err("BTF не найден, CO-RE недоступен (%s).", stage);
    passible_hint("требуется ядро >= 5.8 с CONFIG_DEBUG_INFO_BTF=y.");
    return PASSIBLE_EXIT_BPF;
  }
  if (err == -EPERM || err == -EACCES) {
    passible_err("недостаточно прав для eBPF на этапе %s: %s.", stage,
                 passible_strerror(err));
    passible_hint("запустите от root или выдайте cap_bpf/cap_perfmon "
                  "(см. passible(1), раздел «Привилегии»).");
    return PASSIBLE_EXIT_PRIV;
  }
  if (err == -EINVAL) {
    passible_err("ядро отклонило программу на этапе %s: Invalid argument.",
                 stage);
    passible_hint("возможна несовместимость BPF-объекта с ядром; "
                  "пересоберите проект на этой машине "
                  "(make dist-clean && make build).");
    return PASSIBLE_EXIT_BPF;
  }
  passible_err("не удалось выполнить %s BPF skeleton: %s.", stage,
               passible_strerror(err));
  return PASSIBLE_EXIT_BPF;
}

int bpf_loader_init(passible_config *conf) {
  if (!conf)
    return PASSIBLE_EXIT_INTERNAL;

  running = 1;
  rotate_requested = 0;
  if (setup_signals() != EXIT_OK)
    return PASSIBLE_EXIT_INTERNAL;

  /* open -> set rodata -> load: rodata применяется только до загрузки. */
  skel = passible_bpf__open();
  if (!skel) {
    int err = errno ? -errno : -EINVAL;
    return print_bpf_error("open", err);
  }
  if (skel->rodata) {
    skel->rodata->capture_payload = conf->detection.capture_payload ? 1u : 0u;
  }
  int err = passible_bpf__load(skel);
  if (err) {
    int rc = print_bpf_error("load", err);
    passible_bpf__destroy(skel);
    skel = NULL;
    return rc;
  }
  err = passible_bpf__attach(skel);
  if (err) {
    int rc = print_bpf_error("attach", err);
    passible_bpf__destroy(skel);
    skel = NULL;
    return rc;
  }
  return PASSIBLE_EXIT_OK;
}

int bpf_loader_start_event_loop(void) {
  if (!skel) {
    passible_err("eBPF skeleton не инициализирован.");
    return PASSIBLE_EXIT_INTERNAL;
  }

  struct ring_buffer *rb =
      ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
  if (!rb) {
    passible_err("не удалось создать ring buffer: %s.",
                 passible_strerror(errno));
    passible_hint("проверьте RLIMIT_MEMLOCK (ulimit -l) и версию ядра.");
    return PASSIBLE_EXIT_INTERNAL;
  }

  int status = PASSIBLE_EXIT_OK;
  while (running) {
    int ret = ring_buffer__poll(rb, 100);
    if (ret < 0) {
      if (ret == -EINTR || errno == EINTR) {
        if (!running)
          break;
        continue;
      }
      passible_err("ошибка ring_buffer__poll: %s.", passible_strerror(-ret));
      status = PASSIBLE_EXIT_INTERNAL;
      break;
    }
    if (rotate_requested) {
      rotate_requested = 0;
      logging_reopen();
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