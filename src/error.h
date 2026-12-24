#ifndef PASSIBLE_ERROR_H
#define PASSIBLE_ERROR_H

/* Путь к BTF ядра — используется для диагностики CO-RE. */
#define PASSIBLE_BTF_PATH "/sys/kernel/btf/vmlinux"

/* Коды возврата демона.
 *
 * EXIT_OK/EXIT_FAIL/EXIT_WITH_ERROR из types.h остаются внутренним
 * соглашением модулей; ниже — коды, которые видит shell/systemd. */
#define PASSIBLE_EXIT_OK 0
#define PASSIBLE_EXIT_USAGE 2       /* неверные аргументы командной строки */
#define PASSIBLE_EXIT_CONFIG 3      /* конфиг не найден или не разобран */
#define PASSIBLE_EXIT_IO 4          /* лог/порт недоступны */
#define PASSIBLE_EXIT_PRIV 5        /* не хватает привилегий/capabilities */
#define PASSIBLE_EXIT_BPF 6         /* ядро/BTF/eBPF недоступны */
#define PASSIBLE_EXIT_INTERNAL 7    /* неклассифицированная ошибка */

#if defined(__GNUC__) || defined(__clang__)
#define PASSIBLE_PRINTF_LIKE(fmt_idx, first)                               \
  __attribute__((format(printf, fmt_idx, first)))
#else
#define PASSIBLE_PRINTF_LIKE(fmt_idx, first)
#endif

/* Ошибка: «passible: error: ...» — причина, из-за которой демон не стартовал
 * или остановился. */
void passible_err(const char *fmt, ...) PASSIBLE_PRINTF_LIKE(1, 2);

/* Предупреждение: демон продолжает работу, но условие подозрительно. */
void passible_warn(const char *fmt, ...) PASSIBLE_PRINTF_LIKE(1, 2);

/* Подсказка «как починить»: печатается сразу после ошибки. */
void passible_hint(const char *fmt, ...) PASSIBLE_PRINTF_LIKE(1, 2);

/* Проверка окружения для eBPF перед загрузкой программы:
 * версия ядра, наличие BTF, capabilities, лимит memlock.
 * Возвращает PASSIBLE_EXIT_OK или код ошибки (не PASSIBLE_EXIT_OK). */
int passible_check_bpf_env(void);

/* Человекочитаемое описание errno в стиле passible. */
const char *passible_strerror(int err);

#endif /* PASSIBLE_ERROR_H */