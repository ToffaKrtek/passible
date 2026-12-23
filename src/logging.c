#include "logging.h"
#include "journal.h"
#include "types.h"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <threads.h>
#include <time.h>

#define DEDUP_CACHE_SIZE 256
#define DEDUP_TTL_MS 10000
#define LOG_BUF_SZ (64 * 1024)
#define LOG_FLUSH_EVERY 32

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
static unsigned pending;
static int inited;
static int shut_down;

static uint64_t get_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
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

int logging_init(const passible_config *conf, const char *log_path) {
  if (!conf || inited)
    return EXIT_WITH_ERROR;

  target = conf->log_target;
  conf_lvl = conf->log_level;

  memset(dedup_cache, 0, sizeof(dedup_cache));
  dedup_next_idx = 0;
  shut_down = 0;
  pending = 0;

  if (mtx_init(&lock, mtx_plain) != thrd_success) {
    return EXIT_WITH_ERROR;
  }
  inited = 1;

  if (conf->log_target == PASSIBLE_LOG_STDERR) {
    fptr = stderr;
    return EXIT_OK;
  }
  if (conf->log_target == PASSIBLE_LOG_FILE) {
    if (!log_path || log_path[0] == '\0') {
      fptr = NULL;
      mtx_destroy(&lock);
      inited = 0;
      return EXIT_WITH_ERROR;
    }
    fptr = fopen(log_path, "a");
    if (!fptr) {
      mtx_destroy(&lock);
      inited = 0;
      return EXIT_WITH_ERROR;
    }
    if (setvbuf(fptr, log_buf, _IOFBF, sizeof(log_buf)) != 0) {
      fclose(fptr);
      fptr = NULL;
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
