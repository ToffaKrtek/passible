# passible — контекст проекта и задачи до завершения

> Файл-контекст для разработки. Описывает текущее состояние, оценку
> завершённости, известные баги и полный список задач до релиза.
> В конце — сценарии использования (use cases) с примерами.

Обновлено: 2026-12-08

---

## 1. Что такое passible

Пассивный профайлер сети L4–L7 на eBPF: наблюдает за исходящими
соединениями хоста, применяет правила из `/etc/passible/conf.yml` и
генерирует алерты на аномалии — подозрительные порты, «heartbeat»
соединения (признак C2/майнеров), активность недоверенных процессов.
Вывод — JSONL-лог и/или метрики Prometheus. Цель: Linux, ядро ≥ 5.8, BTF.

**Позиционирование по README:** «без перехвата payload по умолчанию,
минимальный overhead». При этом заявлен диапазон L4–L7 — см. разрыв
в разделе 3.

---

## 2. Оценка завершённости

Сводно: **~25% до production-готовности.** Рабочий MVP «поймал TCP-соединение
— записал строку в лог» существует, но из-за багов (см. раздел 3) в текущем
виде демон события не получает и конфигурацию не читает.

| Модуль | Файлы | Готовность | Комментарий |
|---|---|---|---|
| Каркас сборки | `CMakeLists.txt`, `generate_skeleton.sh` | 80% | Не задан стандарт C, install() выключен, нужен vmlinux.h |
| Конфигурация | `config.c/.h` | 85% | Парсер YAML рабочий, но есть баг с `true/false` и утечки |
| Логирование | `logging.c/.h` | 30% | Только запись строки; нет уровней, JSON, journald |
| eBPF-программа | `src/bpf/passible.bpf.c`, `event.h` | 40% | Только TCP ESTABLISHED, payload/bytes пустые |
| Загрузчик BPF | `bpf_loader.c/.h` | 40% | Нет attach, нет обработки сигналов, нет errno |
| Обработка событий | `event_handler.c/.h` | 10% | Заглушка: печатает "THIS IS EVENT" |
| Оркестрация (`main.c`) | `main.c` | 15% | Всё важное в TODO-комментариях |
| Детектор аномалий | — | 0% | Модуля нет вообще |
| Сетевые фильтры (whitelist/CIDR) | — | 0% | Распарсены, но не применяются |
| Prometheus-экспорт | — | 0% | HTTP-сервер/метрики отсутствуют |
| Тесты / CI / упаковка / доки | — | 5% | README есть; тестов, CI, unit-файла нет |

---

## 3. Критические blocker'ы (демон не работает end-to-end)

Эти пункты нужно закрыть первыми — без них даже «заглушка» не ловит события.

1. **`vmlinux.h` отсутствует в репозитории.** `passible.bpf.c` начинается с
   `#include "vmlinux.h"`, но файла нет. Сборка BPF падает. Нужен шаг
   генерации: `bpftool btf dump file /sys/kernel/btf/vmlinux format c > src/bpf/vmlinux.h`.
2. **Нет `passible_bpf__attach(skel)` в `bpf_loader_init()`.** Скелет
   загружается (`open_and_load`), но tracepoint не подключается — события
   в ring buffer не поступают никогда.
3. **`main.c` не загружает конфигурацию.** Вызов `config_load` закомментирован;
   конфиг-файл не читается, пути и правила не применяются.
4. **`event_handler.c` — заглушка.** Событие не парсится, PID→имя не
   резолвится, whitelist/детектор не вызываются, JSON не формируется.
5. **Заявлено L7, по факту только L4.** `bytes = 0`, `payload` не заполняется,
   `payload_len` не ставится. Профайлинг L7 не реализован.

---

## 4. Баги и риски (не блокируют запуск, но надо починить)

1. **`types.h`: `#define EXIT_OK 0;` и т.п. — с точкой с запятой.**
   `return EXIT_OK;` разворачивается в `return 0;;`. В присваиваниях
   (`x = EXIT_OK`) это ошибка компиляции. Убрать `;` из макросов.
2. **Парсинг `true/false` в конфиге.** libyaml отдаёт скаляр `"true"`, а код
   зовёт `atoi("true") == 0`. В `conf.yml` `ignore_localhost: true` молча
   становится `0` (выключено). Нужен хелпер `parse_bool` (`true/1/yes/on`).
3. **`config_free` — утечки и отсутствие обнуления.** Освобождается сам массив
   `ignore_destinations`/`trusted_processes`, но не его элементы-строки
   (каждый `strdup` утекает). После `free` указатели не обнуляются → риск
   double-free. Освобождать элементы в цикле, затем `memset`/обнуление.
4. **`bpf_loader.c` использует `errno`, но `<errno.h>` не подключён**
   (подключён только `asm-generic/errno-base.h`).
5. **`CMakeLists.txt`: `set(CMAKE_STANDARD 11)` — неверная переменная.**
   Нужно `set(CMAKE_C_STANDARD 11)` / `CMAKE_C_STANDARD_REQUIRED`.
6. **`ring_buffer__poll` крутится в `while(1)` без выхода по сигналу** —
   `EINTR` сработает только если сигнал придёт с SA_RESTART=false; обработчик
   сигналов вообще не установлен.
7. **Только IPv4** (`dst_ip4`) и **только TCP** (`IPPROTO_TCP`, tracepoint
   `inet_sock_set_state`). IPv6 и UDP не покрыты.
8. **Нет защиты от доверенных служб ядра/системных PID 0/1/2** при резолве.
9. **`event_handler` сверяет `data_sz == sizeof(struct passible_event)`** —
   хрупко при изменении структуры; лучше `>=` + проверка версии события.

---

## 5. Задачи до завершения

Отмечай `[x]` по мере выполнения.

### Этап 0 — починить сборку и запуск (blocker'ы)
- [ ] Генерировать `vmlinux.h` (скрипт/шаг в `generate_skeleton.sh` + CMake) и
      задокументировать зависимость от bpftool/BTF.
- [ ] Добавить `passible_bpf__attach()` / `passible_bpf__detach()` в `bpf_loader`.
- [ ] Починить `types.h` — убрать `;` из `EXIT_*` макросов.
- [ ] Подключить `<errno.h>` в `bpf_loader.c`.
- [ ] Починить `CMAKE_C_STANDARD` в `CMakeLists.txt`.
- [ ] Проверить, что `cmake --build` собирает и BPF-объект, и бинарник.

### Этап 1 — рабочий MVP end-to-end
- [ ] `main.c`: разбор аргументов (`-c/--config`, `-h/--help`, `-v/--version`),
      getopt_long.
- [ ] `main.c`: загрузка конфига → инициализация логгера из конфига
      (`log_file`, `log_level`) вместо хардкода `/tmp/passible_test.log`.
- [ ] `main.c`: обработчики SIGINT/SIGTERM → корректный detach BPF,
      `logging_shutdown`, выход 0.
- [ ] `event_handler.c`: собрать событие в структурированный JSONL-алерт
      (ts, pid, comm, uid, proto, dst_ip, dst_port, bytes) и записать.
- [ ] Форматирование IPv4 из `dst_ip4` (htonl/inet_ntop) и порта (ntohs).
- [ ] Резолв PID → имя процесса (из события `comm`, с фолбэком в `/proc/<pid>/comm`).
- [ ] Убрать тестовые строки/`printf` из `main.c`.

### Этап 2 — логирование по-взрослому
- [ ] Фильтрация по `log_level` (ERROR/WARNING/INFO/DEBUG) в `logging.*`.
- [ ] JSON-экранирование значений (защита от битого JSONL).
- [ ] Опциональный вывод в journald (`sd_journal_print`) — опция конфига.
- [ ] Потокобезопасная запись (мьютекс) — понадобится с потоками Prometheus.

### Этап 3 — сетевые фильтры (whitelist)
- [ ] Парсинг и матчинг CIDR для `ignore_destinations` (сейчас строки лежат
      как есть, сравнение не делается).
- [ ] `ignore_localhost` (127.0.0.0/8, ::1).
- [ ] `ignore_private_networks` (RFC1918 + link-local).
- [ ] `ignore_public_dns` (список публичных резолверов).
- [ ] Порядок применения: событие → сеть-фильтр → процесс-фильтр → детектор.

### Этап 4 — детектор аномалий (ядро ценности)
- [ ] Структура состояния по (pid/comm, dst) — скользящее окно.
- [ ] `trusted_processes` — исключение из алертов.
- [ ] `suspicious_ports` — алерт при подключении на порт из списка.
- [ ] Heartbeat-детектор: регулярные соединения с интервалом ≤
      `min_heartbeat_interval_sec` → признак C2/майнера.
- [ ] Entropy check (`enable_entropy_check`) — оценка энтропии payload.
- [ ] Эвристики «майнер/бэкдор»: известные пул-порты (3333/14444/…),
      длинноживущие соединения, DNS-tunneling.
- [ ] Пороги/дедупликация алертов (не спамить на каждое соединение).

### Этап 5 — покрытие протоколов и L4–L7
- [ ] IPv6 (`dst_ip6`) в структуре события и в выводе.
- [ ] UDP (отдельный tracepoint/kprobe — `inet_sock_set_state` покрывает и его).
- [ ] Реальный сбор payload для L7 (с учётом «по умолчанию без payload»:
      включить опцией конфига) + `bytes`/`payload_len`.
- [ ] Метрики объёма (bytes/пакеты) по соединению.

### Этап 6 — Prometheus-экспорт
- [ ] Лёгкий HTTP-сервер `/metrics` на отдельном потоке (libmicrohttpd или сокет).
- [ ] Метрики: счётчики алертов по типам, активные соединения, хелс-метрики.
- [ ] Учёт `prometheus.enabled` / `prometheus.port` из конфига.
- [ ] Корректная остановка потока при сигнале.

### Этап 7 — production-готовность
- [ ] Юнит-тесты (парсер конфига, CIDR-матчинг, детекторы) + интеграционный тест.
- [ ] CI (сборка + статанализ + тесты; clang-tidy).
- [ ] systemd unit-файл (`passible.service`), User/DropCapabilities, BPF-льготы.
- [ ] `install()` в CMake + `conf.yml.example` в репо (сейчас закомментирован).
- [ ] man-страница / README: установка, зависимости (clang, libbpf, bpftool,
      libyaml), запуск с привилегиями.
- [ ] Обработка ошибок и graceful-деградация (нет BTF → понятное сообщение).
- [ ] Ротация/ограничение размера JSONL-лога.

---

## 6. Сценарии использования (use cases) с примерами

> Примеры описывают целевое поведение (после реализации этапов 0–6).
> Формат алерта — JSONL, по одному объекту на строку.

### USC-1. Алерт на подключение к подозрительному порту

Конфиг (`/etc/passible/conf.yml`):
```yaml
log_file: /var/log/passible.log
log_level: info
detection:
  suspicious_ports: [4444, 5555]
  trusted_processes: [sshd, nginx]
```
Запуск:
```bash
sudo ./passible -c /etc/passible/conf.yml
```
Процесс `curl` открыл соединение с `203.0.113.7:4444`. В логе:
```json
{"ts":1733644800.123,"type":"suspicious_port","pid":4212,"comm":"curl","uid":1000,"proto":"tcp","dst_ip":"203.0.113.7","dst_port":4444,"severity":"warning","rule":"suspicious_ports"}
```

### USC-2. Обнаружение майнера по heartbeat-соединениям

Конфиг:
```yaml
detection:
  min_heartbeat_interval_sec: 20
```
Неизвестный процесс `xmrig` каждые ~15 с переподключается к `pool.example:3333`.
Детектор копил интервалы и выдал:
```json
{"ts":1733644900.500,"type":"heartbeat","pid":5301,"comm":"xmrig","uid":0,"proto":"tcp","dst_ip":"198.51.100.10","dst_port":3333,"severity":"critical","rule":"min_heartbeat_interval_sec","observed_interval_sec":15.2,"count":7}
```

### USC-3. Белые списки подавляют шум (whitelist)

Конфиг:
```yaml
network:
  ignore_localhost: true
  ignore_private_networks: true
  ignore_destinations: ["10.0.0.0/8"]
detection:
  trusted_processes: [nginx]
  suspicious_ports: [8080]
```
`nginx` ходит на `10.0.5.9:8080`. Событие **отфильтровано** (доверенный
процесс + приватная сеть + ignore_destinations) — в алерт не попадает.

### USC-4. Экспорт метрик в Prometheus

Конфиг:
```yaml
prometheus:
  enabled: true
  port: 9090
```
```bash
curl -s localhost:9090/metrics
```
Ожидаемый вывод:
```
# HELP passible_alerts_total Total alerts by type
# TYPE passible_alerts_total counter
passible_alerts_total{type="suspicious_port"} 3
passible_alerts_total{type="heartbeat"} 1
# HELP passible_active_connections Active tracked connections
# TYPE passible_active_connections gauge
passible_active_connections 42
```

### USC-5. Работа как systemd-сервис

Установка и запуск:
```bash
sudo cmake --install build
sudo systemctl enable --now passible.service
journalctl -u passible -f
```
Ожидаемо: демон стартует с `User=root` (или с BPF-льготами), читает
`/etc/passible/conf.yml`, пишет алерты в journald/JSONL, корректно
останавливается по `systemctl stop` (detach eBPF, без утечек).

### USC-6. Понятная деградация без BTF

Хост без BTF / ядро < 5.8:
```bash
sudo ./passible -c /etc/passible/conf.yml
```
Ожидаемо (вместо падения):
```
passible: BTF не найден, CO-RE недоступен. Требуется ядро >= 5.8 с CONFIG_DEBUG_INFO_BTF=y.
```
Код выхода — ненулевой, сообщение человекочитаемое.
