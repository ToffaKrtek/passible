#!/usr/bin/env bash
# Устарело: вся генерация eBPF вынесена в Makefile.
# Оставлено для совместимости — делегирует в `make build`.
#
# Полный цикл:   make            (vmlinux.h → BPF → skeleton → userspace)
# Только скелет: make src/bpf/passible.skel.h
set -euo pipefail
cd "$(dirname "$0")"
exec make src/bpf/passible.skel.h
