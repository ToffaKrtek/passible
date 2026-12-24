#include "logging.h"
#include "error.h"
#include "journal.h"
#include "types.h"
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <threads.h>
#include <time.h>
#include <unistd.h>

#define DEDUP_CACHE_SIZE 256
#define DEDUP_TTL_MS 10000
#define LOG_BUF_SZ (64 * 1024)
#define LOG_FLUSH_EVERY 32
/* Проверять размер файла дорого (fstat), поэтому не на каждой строке. */
#define ROTATE_CHECK_EVERY 256

static _Atomic uint64_t stat_emitted;
static _Atomic uint64_t stat_suppressed;

typedef struct {
  uint64_t key;
  uint64_t first_seen_ns;
  uint64_t last_seen_ns;
  uint64_t count;
  passible_log_level lvl;
  char *pending;
} dedup_entry_t;

static dedup_entry_t dedup_cache[DEDUP_CACHE_SIZE];
static size_t dedup_next_idx;

static mtx_t lock;
static FILE *fptr;
static passible_log_level conf_lvl = PASSIBLE_LOG_LEVEL_ERROR;
static passible_log_target target = PASSIBLE_LOG_FILE;

static char log_buf[LOG_BUF_SZ];
static char log_path[PATH_MAX];
static off_t max_log_bytes;
static int max_log_files;
static unsigned since_size_check;
static unsigned pending;
static int inited;
static int shut_down;

static uint64_t get_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

/* Открывает файл лога с буферизацией; на ошибке печатает диагностику. */
static FILE *open_log_file(const char *path, const char *mode) {
  FILE *fh = fopen(path, mode);
  if (!fh) {
    int err = errno;
    passible_err("не удалось открыть лог '%s' (%s): %s.", path, mode,
                 passible_strerror(err));
    if (err == EACCES || err == EPERM)
      passible_hint("проверьте права на файл лога; в /tmp root не может "
                    "переоткрыть файл, созданный другим пользователем "
                    "(fs.protected_regular).");
    else if (err == ENOENT)
      passible_hint("создайте каталог и файл лога заранее, например: "
                    "sudo install -d -m 755 /var/log && "
                    "sudo install -m 640 /dev/null <путь>");
    return NULL;
  }
  if (setvbuf(fh, log_buf, _IOFBF, sizeof(log_buf)) != 0) {
    fclose(fh);
    passible_err("не удалось настроить буферизацию лога '%s'.", path);
    return NULL;
  }
  return fh;
}

/* Ротация: <лог> -> <лог>.1 -> ... -> <лог>.<max_log_files>.
 * Строки не теряются: буфер сбрасывается до переименования. */
static void rotate_locked(void) {
  if (!fptr)
    return;
  fflush(fptr);
  fclose(fptr);
  fptr = NULL;

  char src[PATH_MAX], dst[PATH_MAX];
  if (max_log_files <= 0) {
    /* Архивы не храним — просто обрезаем файл. */
    fptr = open_log_file(log_path, "w");
    if (!fptr)
      passible_err("ротация: лог '%s' не открыт, запись приостановлена.",
                   log_path);
    return;
  }

  for (int i = max_log_files - 1; i >= 1; i--) {
    snprintf(src, sizeof(src), "%s.%d", log_path, i);
    snprintf(dst, sizeof(dst), "%s.%d", log_path, i + 1);
    if (rename(src, dst) != 0 && errno != ENOENT)
      passible_warn("ротация: не удалось переместить %s -> %s: %s.", src, dst,
                    passible_strerror(errno));
  }
  snprintf(dst, sizeof(dst), "%s.1", log_path);
  if (rename(log_path, dst) != 0 && errno != ENOENT)
    passible_warn("ротация: не удалось переместить %s -> %s: %s.", log_path,
                  dst, passible_strerror(errno));

  fptr = open_log_file(log_path, "a");
  if (!fptr)
    passible_err("ротация: лог '%s' не открыт, запись приостановлена.",
                 log_path);
}

static void maybe_rotate_locked(void) {
  if (target != PASSIBLE_LOG_FILE || !fptr || max_log_bytes <= 0)
    return;
  if (++since_size_check < ROTATE_CHECK_EVERY)
    return;
  since_size_check = 0;

  struct stat st;
  if (fstat(fileno(fptr), &st) != 0)
    return;
  if (st.st_size <= max_log_bytes)
    return;
  rotate_locked();
}

uint64_t logging_dedup_key(const char *rule, const char *comm,
                           const char *dst_ip, unsigned short dst_port) {
  uint64_t h = 14695981039346656037ULL;
#define MIX(byte) (h ^= (uint8_t)(byte), h *= 1099511628211ULL)
  if (rule)
    for (const char *p = rule; *p; p++)
      MIX(*p);
  MIX('\0');
  if (comm)
    for (const char *p = comm; *p; p++)
      MIX(*p);
  MIX('\0');
  if (dst_ip)
    for (const char *p = dst_ip; *p; p++)
      MIX(*p);
  MIX('\0');
  MIX((dst_port >> 8) & 0xFF);
  MIX(dst_port & 0xFF);
#undef MIX
  return h ? h : 1;
}

static void write_line_locked(passible_log_level lvl, const char *line) {
  if (target == PASSIBLE_LOG_JOURNALD) {
    journal_print(lvl, line);
    return;
  }
  if (target == PASSIBLE_LOG_NULL || !fptr)
    return;
  maybe_rotate_locked();
  fprintf(fptr, "%s\n", line);
  if (lvl <= PASSIBLE_LOG_LEVEL_WARNING) {
    fflush(fptr);
    pending = 0;
  } else if (++pending >= LOG_FLUSH_EVERY) {
    fflush(fptr);
    pending = 0;
  }
}

static void flush_entry_locked(dedup_entry_t *e) {
  if (!e->pending)
    return;
  if (e->count > 1) {
    char out[1024];
    size_t len = strlen(e->pending);
    if (len > 0 && e->pending[len - 1] == '}' && len + 64 < sizeof(out)) {
      snprintf(out, sizeof(out), "%.*s,\"repeat_count\":%llu}", (int)(len - 1),
               e->pending, (unsigned long long)(e->count - 1));
    } else {
      snprintf(out, sizeof(out), "%s", e->pending);
    }
    write_line_locked(e->lvl, out);
    stat_emitted++;
    stat_suppressed += (e->count - 1);
  }
  free(e->pending);
  e->pending = NULL;
  e->key = 0;
  e->count = 0;
  e->first_seen_ns = 0;
  e->last_seen_ns = 0;
}

static dedup_entry_t *find_locked(uint64_t key) {
  for (size_t i = 0; i < DEDUP_CACHE_SIZE; i++)
    if (dedup_cache[i].pending && dedup_cache[i].key == key)
      return &dedup_cache[i];
  return NULL;
}

static dedup_entry_t *alloc_locked(uint64_t key, passible_log_level lvl,
                                   const char *msg) {
  dedup_entry_t *slot = NULL;
  for (size_t i = 0; i < DEDUP_CACHE_SIZE; i++) {
    size_t idx = (dedup_next_idx + i) % DEDUP_CACHE_SIZE;
    if (!dedup_cache[idx].pending) {
      slot = &dedup_cache[idx];
      dedup_next_idx = (idx + 1) % DEDUP_CACHE_SIZE;
      break;
    }
  }
  if (!slot) {
    size_t best = 0;
    for (size_t i = 0; i < DEDUP_CACHE_SIZE; i++)
      if (dedup_cache[i].first_seen_ns < dedup_cache[best].first_seen_ns)
        best = i;
    slot = &dedup_cache[best];
    flush_entry_locked(slot);
  }
  char *copy = strdup(msg);
  if (!copy)
    return NULL;

  slot->key = key;
  slot->first_seen_ns = get_now_ms();
  slot->last_seen_ns = slot->first_seen_ns;
  slot->count = 1;
  slot->lvl = lvl;
  slot->pending = copy;
  return slot;
}

static void sweep_expired_locked(uint64_t now) {
  for (size_t i = 0; i < DEDUP_CACHE_SIZE; i++) {
    if (dedup_cache[i].pending &&
        now - dedup_cache[i].first_seen_ns >= DEDUP_TTL_MS) {
      flush_entry_locked(&dedup_cache[i]);
    }
  }
}

int logging_init(const passible_config *conf, const char *log_path_in) {
  if (!conf || inited)
    return EXIT_WITH_ERROR;

  target = conf->log_target;
  conf_lvl = conf->log_level;
  max_log_bytes = (conf->log_max_size_mb > 0)
                      ? (off_t)conf->log_max_size_mb * 1024 * 1024
                      : 0;
  max_log_files = conf->log_max_files;
  log_path[0] = '\0';

  memset(dedup_cache, 0, sizeof(dedup_cache));
  dedup_next_idx = 0;
  shut_down = 0;
  pending = 0;
  since_size_check = 0;

  if (mtx_init(&lock, mtx_plain) != thrd_success) {
    return EXIT_WITH_ERROR;
  }
  inited = 1;

  if (conf->log_target == PASSIBLE_LOG_STDERR) {
    fptr = stderr;
    return EXIT_OK;
  }
  if (conf->log_target == PASSIBLE_LOG_FILE) {
    if (!log_path_in || log_path_in[0] == '\0') {
      fptr = NULL;
      mtx_destroy(&lock);
      inited = 0;
      passible_err("log_target: file, но путь к логу не задан.");
      passible_hint("укажите log_file в конфиге или -l <path>.");
      return EXIT_WITH_ERROR;
    }
    if (strlen(log_path_in) >= sizeof(log_path)) {
      fptr = NULL;
      mtx_destroy(&lock);
      inited = 0;
      passible_err("путь к логу '%s' слишком длинный (>= %zu символов).",
                   log_path_in, sizeof(log_path) - 1);
      return EXIT_WITH_ERROR;
    }
    snprintf(log_path, sizeof(log_path), "%s", log_path_in);
    fptr = open_log_file(log_path, "a");
    if (!fptr) {
      log_path[0] = '\0';
      mtx_destroy(&lock);
      inited = 0;
      return EXIT_WITH_ERROR;
    }
    return EXIT_OK;
  }
  if (conf->log_target == PASSIBLE_LOG_JOURNALD) {
    fptr = NULL;
    return EXIT_OK;
  }
  if (conf->log_target == PASSIBLE_LOG_NULL) {
    fptr = NULL;
    return EXIT_OK;
  }
  fptr = NULL;
  mtx_destroy(&lock);
  inited = 0;
  return EXIT_WITH_ERROR;
}

void logging_alert(passible_log_level lvl, const char *event) {
  if (!inited || !event || lvl > conf_lvl)
    return;
  if (mtx_lock(&lock) != thrd_success)
    return;

  sweep_expired_locked(get_now_ms());
  write_line_locked(lvl, event);
  stat_emitted++;
  mtx_unlock(&lock);
}

int logging_alert_agg(passible_log_level lvl, uint64_t key, const char *event) {
  if (!inited || !event || lvl > conf_lvl)
    return EXIT_OK;
  if (key == 0)
    return EXIT_WITH_ERROR;
  if (mtx_lock(&lock) != thrd_success)
    return EXIT_WITH_ERROR;

  uint64_t now = get_now_ms();
  sweep_expired_locked(now);

  dedup_entry_t *slot = find_locked(key);
  if (slot) {
    slot->count++;
    slot->last_seen_ns = now;
    if (lvl > slot->lvl)
      slot->lvl = lvl;
    mtx_unlock(&lock);
    return EXIT_OK;
  }
  slot = alloc_locked(key, lvl, event);
  if (!slot) {
    mtx_unlock(&lock);
    return EXIT_WITH_ERROR;
  }
  /* Первый алерт пишем сразу, повторы агрегируются до flush. */
  write_line_locked(lvl, event);
  stat_emitted++;
  mtx_unlock(&lock);
  return EXIT_OK;
}

void logging_flush(void) {
  if (!inited)
    return;
  if (mtx_lock(&lock) != thrd_success)
    return;
  for (size_t i = 0; i < DEDUP_CACHE_SIZE; i++)
    flush_entry_locked(&dedup_cache[i]);
  if (fptr && fptr != stderr)
    fflush(fptr);
  mtx_unlock(&lock);
}

void logging_reopen(void) {
  if (!inited)
    return;
  if (mtx_lock(&lock) != thrd_success)
    return;
  if (target == PASSIBLE_LOG_FILE && log_path[0] != '\0') {
    if (fptr) {
      fflush(fptr);
      fclose(fptr);
      fptr = NULL;
    }
    fptr = open_log_file(log_path, "a");
    if (!fptr)
      passible_err("переоткрытие лога '%s' не удалось, запись приостановлена.",
                   log_path);
  }
  since_size_check = 0;
  mtx_unlock(&lock);
}

void logging_shutdown(void) {
  if (!inited || shut_down)
    return;
  if (mtx_lock(&lock) != thrd_success)
    return;
  for (size_t i = 0; i < DEDUP_CACHE_SIZE; i++)
    flush_entry_locked(&dedup_cache[i]);
  if (fptr && fptr != stdout && fptr != stderr) {
    fclose(fptr);
    fptr = NULL;
  }
  mtx_unlock(&lock);
  mtx_destroy(&lock);
  shut_down = 1;
  inited = 0;
}
