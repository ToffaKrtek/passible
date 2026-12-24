#include "error.h"
#include "types.h"
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

/* Биты capabilities (linux/capability.h), нужны без подключения libcap. */
#define PASSIBLE_CAP_NET_ADMIN 12
#define PASSIBLE_CAP_SYS_ADMIN 21
#define PASSIBLE_CAP_SYS_RESOURCE 24
#define PASSIBLE_CAP_PERFMON 38
#define PASSIBLE_CAP_BPF 39

#define PASSIBLE_PROC_STATUS "/proc/self/status"
#define PASSIBLE_OSRELEASE "/proc/sys/kernel/osrelease"
#define PASSIBLE_BTF_PATH "/sys/kernel/btf/vmlinux"

void passible_err(const char *fmt, ...) {
  va_list ap;
  fputs("passible: error: ", stderr);
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

void passible_warn(const char *fmt, ...) {
  va_list ap;
  fputs("passible: warning: ", stderr);
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

void passible_hint(const char *fmt, ...) {
  va_list ap;
  fputs("passible: hint: ", stderr);
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

const char *passible_strerror(int err) {
  if (err == 0)
    return "success";
  if (err < 0)
    err = -err;
  return strerror(err);
}

/* Читает CapEff из /proc/self/status. Возвращает 1 при успехе. */
static int read_cap_eff(uint64_t *out) {
  FILE *fh = fopen(PASSIBLE_PROC_STATUS, "r");
  if (!fh)
    return 0;

  char line[256];
  int found = 0;
  while (fgets(line, sizeof(line), fh)) {
    if (strncmp(line, "CapEff:", 7) != 0)
      continue;
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(line + 7, &end, 16);
    if (errno == 0 && end != line + 7) {
      *out = (uint64_t)val;
      found = 1;
    }
    break;
  }
  fclose(fh);
  return found;
}

/* Версия ядра из /proc/sys/kernel/osrelease, например "6.8.9-1-amd64". */
static int read_kernel_version(int *major, int *minor) {
  FILE *fh = fopen(PASSIBLE_OSRELEASE, "r");
  if (!fh)
    return 0;
  char line[128];
  int ok = 0;
  if (fgets(line, sizeof(line), fh)) {
    int ma = 0, mi = 0;
    if (sscanf(line, "%d.%d", &ma, &mi) == 2) {
      *major = ma;
      *minor = mi;
      ok = 1;
    }
  }
  fclose(fh);
  return ok;
}

int passible_check_bpf_env(void) {
  int major = 0, minor = 0;
  if (read_kernel_version(&major, &minor)) {
    if (major < 5 || (major == 5 && minor < 8)) {
      passible_err("ядро %d.%d слишком старое: eBPF CO-RE требует >= 5.8.",
                   major, minor);
      passible_hint("обновите ядро (>= 5.8) и перезагрузитесь.");
      return PASSIBLE_EXIT_BPF;
    }
  } else {
    passible_warn("не удалось определить версию ядра (%s).",
                  PASSIBLE_OSRELEASE);
  }

  if (access(PASSIBLE_BTF_PATH, R_OK) != 0) {
    int saved = errno;
    passible_err("BTF не найден (%s недоступен: %s), CO-RE не работает.",
                 PASSIBLE_BTF_PATH, passible_strerror(saved));
    passible_hint(
        "требуется ядро >= 5.8 с CONFIG_DEBUG_INFO_BTF=y "
        "(проверьте: grep CONFIG_DEBUG_INFO_BTF /boot/config-$(uname -r)); "
        "на некоторых дистрибутивах BTF отключён параметром ядра "
        "integrity_audit=... / ebpf=off.");
    return PASSIBLE_EXIT_BPF;
  }

  uint64_t caps = 0;
  if (read_cap_eff(&caps)) {
    int have_bpf = (caps & ((1ULL << PASSIBLE_CAP_BPF) |
                            (1ULL << PASSIBLE_CAP_PERFMON))) != 0;
    int have_admin = (caps & (1ULL << PASSIBLE_CAP_SYS_ADMIN)) != 0;
    if (geteuid() != 0 && !have_bpf && !have_admin) {
      passible_err("недостаточно привилегий для загрузки eBPF-программы "
                   "(нет CAP_BPF/CAP_PERFMON и нет CAP_SYS_ADMIN).");
      passible_hint("запустите от root (sudo passible ...) или выдайте "
                    "демону capabilities:\n"
                    "  sudo setcap cap_bpf,cap_perfmon,cap_net_admin,"
                    "cap_sys_resource+ep /usr/bin/passible");
      return PASSIBLE_EXIT_PRIV;
    }
    if (!have_admin && (caps & (1ULL << PASSIBLE_CAP_SYS_RESOURCE)) == 0) {
      passible_warn(
          "нет CAP_SYS_RESOURCE: на ядрах < 5.11 ring buffer ограничен "
          "RLIMIT_MEMLOCK.");
    }
  } else {
    passible_warn("не удалось прочитать CapEff из %s.", PASSIBLE_PROC_STATUS);
  }

  struct rlimit rl;
  if (getrlimit(RLIMIT_MEMLOCK, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
      rl.rlim_cur < (64ULL << 20)) {
    passible_warn("RLIMIT_MEMLOCK = %llu KiB, этого мало для ring buffer на "
                  "ядрах < 5.11.",
                  (unsigned long long)(rl.rlim_cur / 1024ULL));
    passible_hint(
        "увеличьте лимит: ulimit -l 64 или LimitMEMLOCK= in systemd.");
  }

  return PASSIBLE_EXIT_OK;
}