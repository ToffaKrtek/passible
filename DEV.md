# DEV.md — цикл разработки passible

Практическое руководство: что поставить, как собрать, как запустить, как
проверить. Проект собирается на любой машине с ядром ≥5.8 и поддержкой BTF.

---

## Содержание

1. [Быстрый старт](#1-быстрый-старт)
2. [Установка зависимостей](#2-установка-зависимостей)
3. [Сборка](#3-сборка)
4. [Запуск](#4-запуск)
5. [Как проверять работу](#5-как-проверять-работу)
6. [Отладка](#6-отладка)
7. [Стиль кода и форматирование](#7-стиль-кода-и-форматирование)
8. [Структура проекта](#8-структура-проекта)
9. [Ссылки](#9-ссылки)

---

## 1. Быстрый старт

```bash
git clone https://github.com/ToffaKrtek/passible.git
cd passible

# 1. Поставить зависимости (определяет дистрибутив автоматически)
make deps          # только показать команды установки
make deps-install  # установить (вызовет sudo)

# 2. Собрать (BPF + skeleton + userspace)
make build

# 3. Запустить
sudo make run

# 4. Проверить модули без сборки
make check

# 5. Отформатировать
make fmt
```

Все команды — в [`Makefile`](Makefile). Справка: `make help`.

---

## 2. Установка зависимостей

### 2.1 Что нужно

| Компонент | Зачем |
|---|---|
| **clang + llvm** | Компиляция eBPF-программы (`-target bpf`) |
| **bpftool** | Генерация `vmlinux.h` и скелета (`passible.skel.h`) |
| **cmake + make** | Сборка userspace-части |
| **pkg-config** | Поиск библиотек |
| **libbpf-dev** (или `libbpf-devel`) | Заголовки и библиотеки eBPF |
| **libyaml-dev** (или `libyaml-devel`) | Парсер YAML-конфига |
| **jq** | Валидация JSONL-логов |
| **git + sudo** | Клон, запуск демона |

**Ядро ≥5.8 с BTF** — условие для работы. Файл `/sys/kernel/btf/vmlinux`
должен существовать. На современных дистрибутивах (Ubuntu 22+, Arch, Fedora
35+) BTF включён по умолчанию.

### 2.2 Команды установки

```bash
make deps           # показать команды для вашего дистрибутива
make deps-install   # выполнить установку (sudo)
```

`make deps-install` сам определяет дистрибутив по файлам `/etc/*-release`
и вызывает нужный пакетный менеджер. На неизвестном дистрибутиве печатает
список требований.

Эквивалентные ручные команды:

| Дистрибутив | Команда |
|---|---|
| **Arch / Omarchy** | `sudo pacman -S --needed clang llvm cmake make pkg-config libbpf libyaml bpf jq` |
| **Debian 12+** | `sudo apt-get update && sudo apt-get install clang llvm cmake make pkg-config libbpf-dev libyaml-dev bpftool jq` |
| **Ubuntu 24.04+** | `sudo apt-get update && sudo apt-get install clang llvm cmake make pkg-config libbpf-dev libyaml-dev bpftool jq` |
| **Ubuntu 22.04** | `sudo apt-get install clang llvm cmake make pkg-config libbpf-dev libyaml-dev jq` + сборка libbpf из исходников (0.5 слишком старый) |
| **Fedora / RHEL 9+** | `sudo dnf install --assumeyes clang llvm cmake make pkg-config libbpf-devel libyaml-devel bpftool jq` |
| **Alpine** | `sudo apk add clang llvm cmake make pkgconfig libbpf-dev yaml-dev bpftool jq` |

> **Arch:** пакет называется `bpf` (не `bpftool`), он даёт `/usr/bin/bpftool`.
> **Ubuntu 22.04:** libbpf 0.5 — недостаточно для скелетов, нужен ≥ 0.6.
> **Debian 12:** `bpftool` доступен как отдельный пакет.

### 2.3 Проверка готовности

```bash
# Ядро и BTF
uname -r
ls -l /sys/kernel/btf/vmlinux || echo "НЕТ BTF"

# Инструменты
for c in clang bpftool cmake make pkg-config jq; do
  printf "%-12s " "$c"
  command -v "$c" >/dev/null && "$c" --version | head -1 || echo "НЕТ"
done

# Библиотеки
for m in libbpf yaml-0.1 libelf; do
  printf "%-10s " "$m"
  pkg-config --modversion "$m" 2>/dev/null || echo "НЕТ"
done
```

---

## 3. Сборка

Сборка автоматизирована через `make`. Если нужно понять, что происходит, —
см. описание шагов ниже.

### 3.1 Цикл сборки

```
Шаг 1:  vmlinux.h   ← генерируется из /sys/kernel/btf/vmlinux
Шаг 2:  passible.bpf.o ← clang -target bpf
Шаг 3:  passible.skel.h ← bpftool gen skeleton
Шаг 4:  build/passible   ← cmake + gcc (userspace)
```

**Когда перегенерировать:**
- При первом клоне — всегда (шаг 1 создаётся автоматически при `make build`).
- После изменения `src/bpf/passible.bpf.c` или `src/bpf/event.h` — `make build`
  (userspace пересоберётся если скелет обновился).
- После смены ядра — `make dist-clean && make build` (старый `vmlinux.h`
  может не совпадать с новым BTF).

### 3.2 Полезные цели

```bash
make check      # проверка модулей без сборки BPF
make fmt        # clang-format --style=LLVM (правит файлы)
make fmt-check  # проверка стиля без правки (для CI)
make tidy       # clang-tidy
make clean      # убрать build/ и скелет
make dist-clean # clean + vmlinux.h (после смены ядра)
```

### 3.3 Отладка сборки

```bash
# compile_commands.json для clangd
cmake -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON

# санитайзеры (ASan/UBSan)
cmake -B build-asan -DCMAKE_C_FLAGS="-fsanitize=address,undefined -g"
cmake --build build-asan
```

### 3.4 Текущий статус сборки

Сборка `make build` **проходит все этапы** (vmlinux.h → BPF-объект → скелет → cmake),
но **не завершается** из-за реальных багов в коде. После закрытия #1–#5 проект соберётся.

Блокирующие ошибки:

| Задача | Ошибка | Файл |
|---|---|---|
| [#4](https://github.com/ToffaKrtek/passible/issues/4) | `errno` undeclared — ошибка компиляции gcc 16 | `bpf_loader.c` |
| [#3](https://github.com/ToffaKrtek/passible/issues/3) | `;` в макросах `EXIT_*` | `types.h` |
| [#1](https://github.com/ToffaKrtek/passible/issues/1) | Нет `vmlinux.h` / `bpftool` | сборка |
| [#2](https://github.com/ToffaKrtek/passible/issues/2) | Нет `passible_bpf__attach` | `bpf_loader.c` |
| [#5](https://github.com/ToffaKrtek/passible/issues/5) | `CMAKE_STANDARD` вместо `CMAKE_C_STANDARD` | `CMakeLists.txt` |

После закрытия #1–#5 сборка завершится. Остальные задачи (6–43) — функционал.

---

## 4. Запуск

```bash
sudo make run
```

Или вручную:

```bash
sudo ./build/passible -c etc/passible/conf.yml
```

Демон требует привилегий для eBPF. Минимальные capabilities:

```bash
sudo setcap cap_bpf,cap_perfmon,cap_kill,cap_sys_resource+ep ./build/passible
```

Остановка — `Ctrl+C` (корректная остановка — задача [#8](https://github.com/ToffaKrtek/passible/issues/8)).

---

## 5. Как проверять работу

### 5.1 Конвейер

```
tracepoint → ring buffer → event_handler → фильтры → детектор → лог
```

По умолчанию лог — `/tmp/passible_test.log` (хардкод в `main.c`).
В конфигурации (`etc/passible/conf.yml`) — `/tmp/passible.log`.

### 5.2 Генерация трафика

**Одиночное соединение:**
```bash
curl -sS -o /dev/null http://example.com
```

**Явный хост:порт:**
```bash
nc -vz 93.184.216.34 80
```

**Heartbeat (имитация C2/майнера):**
```bash
for i in $(seq 1 10); do
  timeout 1 bash -c 'cat < /dev/null > /dev/tcp/203.0.113.7/3333' 2>/dev/null
  sleep 15
done
```

**Подозрительный порт:**
```bash
nc -vz 203.0.113.7 4444
```

> Ловится только TCP `ESTABLISHED` (`newstate == 4`, `oldstate == 0`),
> IPv4. UDP, ICMP и IPv6 не покрываются (задачи [#30](https://github.com/ToffaKrtek/passible/issues/30), [#29](https://github.com/ToffaKrtek/passible/issues/29)).

### 5.3 Проверка лога

```bash
# Посмотреть последние события
tail -f /tmp/passible.log

# Валидация JSONL
jq -c . /tmp/passible.log > /dev/null && echo "JSONL OK"

# Сводка по процессам
jq -r '[.comm, .dst_ip, .dst_port] | @tsv' /tmp/passible.log \
  | sort | uniq -c | sort -rn | head
```

### 5.4 Проверка eBPF

```bash
sudo bpftool prog list | grep -i inet    # программа прикреплена
sudo bpftool map dump name rb           # дамп ring buffer
```

---

## 6. Отладка

```bash
# Трассировка tracepoint
sudo cat /sys/kernel/debug/tracing/trace_pipe | grep inet_sock_set_state

# Системные вызовы и права
sudo strace -f -e trace=bpf,perf_event_open,openat ./build/passible 2>&1 \
  | grep -E 'EPERM|EACCES|EINVAL'

# Память и утечки
sudo valgrind --leak-check=full ./build/passible

# Подробная сборка
cmake --build build -- VERBOSE=1
```

Типовые проблемы:

| Симптом | Причина | Решение |
|---|---|---|
| `vmlinux.h file not found` | Не сгенерирован | `make build` (шаг 1) |
| `bpf/passible.skel.h: Нет файла` | Не собран | `make build` (шаг 2-3) |
| `bpftool: command not found` | Не установлен | `make deps` → `make build` |
| `Failed to open and load BPF skeleton` | Нет прав / нет BTF | `sudo`, проверить `/sys/kernel/btf/vmlinux` |
| Программа запущена, но лог пуст | Нет `attach` | Задача [#2](https://github.com/ToffaKrtek/passible/issues/2) |
| `THIS IS EVENT` вместо данных | `event_handler` — заглушка | Задача [#9](https://github.com/ToffaKrtek/passible/issues/9) |

---

## 7. Стиль кода и форматирование

```bash
make fmt          # форматирование (правит файлы)
make fmt-check    # проверка без правки
make tidy         # clang-tidy
```

Стандарт — C11 с расширениями (`gnu11`). `.clang-format` / `.clang-tidy`
отсутствуют (задача [#38](https://github.com/ToffaKrtek/passible/issues/38)).
До их появления используется стиль LLVM — весь текущий код ему соответствует.

---

## 8. Структура проекта

```
Makefile            автоматизация сборки (make build, make run, make deps)
CMakeLists.txt      сборка userspace
generate_skeleton.sh  старая версия генерации BPF (см. Makefile)
etc/passible/conf.yml  конфигурация
src/
  main.c            точка входа
  config.c/.h       парсер YAML
  bpf_loader.c/.h   загрузчик eBPF
  event_handler.c/.h обработчик событий
  logging.c/.h      запись в лог
  types.h           коды выхода
  bpf/
    passible.bpf.c  eBPF: tracepoint inet_sock_set_state
    event.h         struct passible_event
    vmlinux.h       генерируется
    passible.skel.h генерируется
CONTEXT.md          план задач
DEV.md              это файл
```

Формат алертов и сценарии — [`CONTEXT.md`](CONTEXT.md), раздел 6.

---

## 9. Ссылки

### eBPF / libbpf
- libbpf: <https://github.com/libbpf/libbpf>
- libbpf-bootstrap: <https://github.com/libbpf/libbpf-bootstrap>
- Kernel BPF docs: <https://docs.kernel.org/bpf/>
- BTF / CO-RE: <https://docs.kernel.org/bpf/btf.html>
- Ring buffer: <https://docs.kernel.org/bpf/ringbuf.html>
- What is eBPF: <https://ebpf.io/what-is-ebpf/>

### bpftool
- man: <https://man.archlinux.org/man/bpftool.8.en>
- Генерация скелетов: <https://docs.kernel.org/bpf/bpftool/gen.html>

### Привилегии
- Capabilities: <https://man7.org/linux/man-pages/man7/capabilities.7.html>
- systemd.exec: <https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html>

### Прочее
- Prometheus exposition format: <https://prometheus.io/docs/instrumenting/exposition_formats/>
- Prometheus writing exporters: <https://prometheus.io/docs/instrumenting/writing_exporters/>
- MITRE ATT&CK (T1071/T1090): <https://attack.mitre.org/>

### Трекер
- Задачи: <https://github.com/ToffaKrtek/passible/issues>
- План: [`CONTEXT.md`](CONTEXT.md)
