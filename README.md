# passible

**Passive L4–L7 Network Profiler** для обнаружения бекдоров, майнеров и
подозрительной сетевой активности.

`passible` — легковесный демон на C, который пассивно наблюдает за
исходящими сетевыми соединениями хоста с помощью eBPF, применяет правила из
конфигурации и генерирует алерты при обнаружении аномалий: подозрительных
портов, регулярных «heartbeat»-соединений, активности недоверенных
процессов и других признаков вредоносного поведения.

По умолчанию payload не перехватывается — в лог пишутся только метаданные
соединения. Конфигурация — `/etc/passible/conf.yml`, вывод — JSONL-лог
и/или метрики Prometheus. Рассчитан на Linux с ядром ≥ 5.8 и BTF.

## Возможности

- Пассивное наблюдение за исходящими соединениями: TCP и UDP, IPv4 и IPv6.
- Детекторы аномалий:
  - подключения к подозрительным портам (`suspicious_ports`);
  - heartbeat-соединения (C2/майнеры) по регулярности переподключений;
  - порты майнинг-пулов;
  - долгоживущие соединения;
  - DNS-туннелирование;
  - высокая энтропия payload (опционально, при `capture_payload: true`).
- Белые списки: локальный трафик, приватные сети, публичные DNS,
  произвольные CIDR, доверенные процессы.
- JSONL-лог с агрегацией повторяющихся алертов (`repeat_count`).
- Встроенная ротация лога по размеру и переоткрытие по `SIGHUP`
  (совместимо с `logrotate`).
- HTTP-сервер Prometheus: `/metrics` и `/healthz` (только `127.0.0.1`).
- Понятная диагностика: коды выхода, проверка ядра/BTF/capabilities до
  загрузки eBPF.
- systemd unit с минимальными capabilities (без запуска от root).

## Требования

- Linux, ядро **≥ 5.8** с `CONFIG_DEBUG_INFO_BTF=y`
  (файл `/sys/kernel/btf/vmlinux`).
- Для сборки: `clang`, `llvm`, `bpftool`, `cmake` ≥ 3.19, `make`,
  `pkg-config`, `libbpf` ≥ 0.6, `libyaml`, `libmicrohttpd`.
  Опционально: `libsystemd` (журнал journald), `jq` (проверка JSONL).
- Для запуска: root либо capabilities `CAP_BPF`, `CAP_PERFMON`,
  `CAP_NET_ADMIN`, `CAP_SYS_RESOURCE`.

Установка зависимостей (дистрибутив определяется автоматически):

```bash
make deps           # показать команды для вашего дистрибутива
make deps-install   # установить (через sudo)
```

Подробнее — в [DEV.md](DEV.md).

## Сборка

```bash
git clone https://github.com/ToffaKrtek/passible.git
cd passible

make build          # vmlinux.h → eBPF-объект → skeleton → userspace
make check          # синтаксическая проверка модулей
ctest --test-dir build --output-on-failure
```

`make build` сам генерирует `src/bpf/vmlinux.h` из BTF текущего ядра и
скелет `src/bpf/passible.skel.h` (через `bpftool`).

## Запуск

От root:

```bash
sudo ./build/passible -c etc/passible/conf.yml
```

Или без root — с capabilities:

```bash
sudo setcap cap_bpf,cap_perfmon,cap_net_admin,cap_sys_resource+ep ./build/passible
./build/passible -c etc/passible/conf.yml
```

Опции:

```
-c, --config <path>   путь к конфигурации (по умолчанию /etc/passible/conf.yml)
-l, --logpath <path>  путь к логу (переопределяет log_file)
-d, --debug           отладочный вывод и дамп конфигурации
-h, --help            справка
-v, --version         версия
```

Коды выхода: `0` успех, `2` неверное использование, `3` ошибка конфигурации,
`4` ошибка I/O (лог/порт), `5` недостаточно прав, `6` проблема ядра/BTF/eBPF,
`7` внутренняя ошибка.

### Демо-конфигурация

`etc/passible/conf.yml` — рабочий пример с подозрительными портами,
майнинг-пулами и Prometheus. Полный список ключей с комментариями:
`etc/passible/conf.yml.example`.

## Формат алертов и событий (JSONL)

Один объект на строку. Пример обычного события:

```json
{"ts":1733644800.123,"pid":4212,"comm":"curl","uid":1000,"proto":"tcp","family":"ipv4","dst_ip":"203.0.113.7","dst_port":4444,"bytes":4096}
```

Пример алерта на подозрительный порт:

```json
{"ts":1733644800.123,"type":"suspicious_port","pid":4212,"comm":"curl","uid":1000,"proto":"tcp","dst_ip":"203.0.113.7","dst_port":4444,"severity":"warning","rule":"suspicious_ports"}
```

Пример heartbeat-алерта:

```json
{"ts":1733644900.500,"type":"heartbeat","pid":5301,"comm":"xmrig","uid":0,"proto":"tcp","dst_ip":"198.51.100.10","dst_port":3333,"severity":"critical","rule":"min_heartbeat_interval_sec","observed_interval_sec":15,"count":7}
```

`ts` — Unix-время в секундах с миллисекундами.

## Метрики Prometheus

При `prometheus.enabled: true` поднимается HTTP-сервер на `127.0.0.1`:

```bash
curl -s http://127.0.0.1:9090/healthz
curl -s http://127.0.0.1:9090/metrics
```

Метрики включают `passible_alerts_total{type=...}`,
`passible_events_total`, счётчики отфильтрованных событий и
`passible_active_connections`.

## Установка

```bash
cmake -B build -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build
sudo cmake --install build
```

Устанавливаются:

- `/usr/bin/passible`;
- `/etc/passible/conf.yml.example`;
- `/usr/lib/systemd/system/passible.service`;
- `/etc/logrotate.d/passible`;
- `/usr/share/man/man1/passible.1`, `/usr/share/man/man5/passible.conf.5`.

## systemd

Unit запускает демон от пользователя `passible` с capabilities
(`CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_SYS_RESOURCE`) вместо
`User=root`.

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin passible
sudo install -Dm644 /etc/passible/conf.yml.example /etc/passible/conf.yml
sudo systemctl daemon-reload
sudo systemctl enable --now passible
journalctl -u passible -f
```

`systemctl reload passible` отправляет `SIGHUP` и переоткрывает лог.

## Ротация логов

По умолчанию встроенная ротация: при превышении `log_max_size_mb` (100 MB)
файл сдвигается в `*.1` … `*.N` (`log_max_files`, по умолчанию 5).
Установить `log_max_size_mb: 0`, чтобы отключить встроенную ротацию.

Для внешней ротации установлен `/etc/logrotate.d/passible`; после ротации
он отправляет `SIGHUP` (`systemctl reload passible`), и passible
переоткрывает файл без потери строк.

## Безопасность и приватность

- По умолчанию `capture_payload: false` — содержимое трафика не читается и
  не записывается.
- В лог попадают метаданные: время, `pid`, `comm`, `uid`, протокол,
  IP/порт назначения, объём байт.
- При `capture_payload: true` собираются только первые 128 байт
  (`MAX_PAYLOAD`); это повышает риск утечки чувствительных данных в лог.
- Демон работает с минимальным набором capabilities; unit использует
  `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`.
- Файл лога рекомендуется создавать с правами `0640 root:passible`.

## Ограничения

- L7 — это не полный DPI: без `capture_payload` доступны только метаданные
  L4, с `capture_payload` — первые 128 байт прикладного потока. TLS не
  расшифровывается.
- Нет исторического хранилища: события идут в JSONL и метрики.
- Prometheus-сервер слушает только `127.0.0.1`.

## Разработка

```bash
make fmt          # clang-format (LLVM)
make fmt-check    # проверка стиля
make tidy         # clang-tidy
make check        # синтаксическая проверка
ctest --test-dir build
```

Тесты (`tests/`) используют собственный мини-фреймворк и запускаются через
CTest. CI (GitHub Actions) собирает проект, прогоняет тесты, проверяет
стиль, clang-tidy и ASan/UBSan.

## Лицензия

MIT — см. [LICENSE](LICENSE).
