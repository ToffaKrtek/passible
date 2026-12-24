# Makefile — автоматизация цикла разработки passible
#
# Собирает eBPF + userspace, запускает, проверяет.
# Поддерживает: Arch, Debian/Ubuntu, Fedora/RHEL, Alpine.
#
# Использование:
#   make            — полная сборка (BPF → skeleton → userspace)
#   make run        — собрать и запустить демон (sudo)
#   make check      — синтаксическая проверка модулей без BPF-зависимостей
#   make clean      — убрать build/ и сгенерированные файлы
#   make dist-clean — clean + vmlinux.h (после смены ядра)
#   make fmt        — форматирование clang-format
#   make tidy       — clang-tidy
#   make deps       — команды установки зависимостей для вашего дистрибутива
#   make help       — справка

SHELL := /bin/bash
.SHELLFLAGS := -o pipefail -ec
.ONESHELL:
.DEFAULT_GOAL := build

# --------------- обнаружение дистрибутива ---------------
ifeq ($(wildcard /etc/arch-release),)
  ifeq ($(wildcard /etc/debian_version),)
    ifeq ($(wildcard /etc/fedora-release),)
      ifeq ($(wildcard /etc/alpine-release),)
        DISTRO := unknown
      else
        DISTRO := alpine
      endif
    else
      DISTRO := fedora
    endif
  else
    DISTRO := debian
  endif
else
  DISTRO := arch
endif

# --------------- архитектура для -target bpf ---------------
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
  BPF_ARCH := x86
else ifeq ($(UNAME_M),aarch64)
  BPF_ARCH := arm64
else ifeq ($(UNAME_M),arm64)
  BPF_ARCH := arm64
else
  BPF_ARCH := $(UNAME_M)
endif

# --------------- переменные ---------------
BPF_SRC   := src/bpf/passible.bpf.c
BPF_OBJ   := build/passible.bpf.o
VMLINUX_H := src/bpf/vmlinux.h
SKEL_H    := src/bpf/passible.skel.h
BINARY    := build/passible
CONF      := etc/passible/conf.yml
BTF_FILE  := /sys/kernel/btf/vmlinux

.PHONY: all build run check clean dist-clean fmt fmt-check tidy deps deps-install help vmlinux-check

all: build

# ===== сборка =====
build: $(SKEL_H)
	@echo "==> Сборка userspace (cmake)"
	cmake -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON 2>&1 | tail -4
	cmake --build build 2>&1 | tail -12
	@echo "✅ Готово: ./$(BINARY)"

# vmlinux.h: order-only проверка, чтобы не ломать инкрементальность
vmlinux-check:
	@if [ -s "$(VMLINUX_H)" ]; then exit 0; fi; \
	echo "==> vmlinux.h отсутствует или пуст, генерирую из $(BTF_FILE)"; \
	if ! command -v bpftool >/dev/null 2>&1; then \
	  echo "❌ bpftool не найден. Установите зависимости: make deps"; \
	  exit 1; \
	fi; \
	if [ ! -r "$(BTF_FILE)" ]; then \
	  echo "❌ Нет доступа к $(BTF_FILE)."; \
	  echo "   Требуется ядро >=5.8 с CONFIG_DEBUG_INFO_BTF=y."; \
	  exit 1; \
	fi; \
	bpftool btf dump file "$(BTF_FILE)" format c > "$(VMLINUX_H).tmp"; \
	mv "$(VMLINUX_H).tmp" "$(VMLINUX_H)"; \
	echo "✅ $(VMLINUX_H): $$(wc -l < "$(VMLINUX_H)") строк"

# Скелет пересобирается при изменении BPF-исходников.
# order-only vmlinux-check гарантирует наличие vmlinux.h, не влияя на timestamp.
$(SKEL_H): $(BPF_SRC) src/bpf/event.h | vmlinux-check
	@echo "==> Компиляция eBPF ($(BPF_SRC), arch=$(BPF_ARCH))"
	@mkdir -p build
	if ! command -v bpftool >/dev/null 2>&1; then \
	  echo "❌ bpftool не найден. Установите зависимости: make deps"; \
	  exit 1; \
	fi
	clang -g -O2 -target bpf -D__TARGET_ARCH_$(BPF_ARCH) \
	      -I src/bpf -c $(BPF_SRC) -o $(BPF_OBJ)
	bpftool gen skeleton $(BPF_OBJ) > $(SKEL_H).tmp
	mv $(SKEL_H).tmp $(SKEL_H)
	@echo "✅ eBPF объект и скелет перегенерированы"

# ===== запуск =====
run: build
	@echo "==> Запуск (sudo)"
	sudo ./$(BINARY) -c $(CONF)

# ===== проверка =====
check:
	@echo "==> Синтаксическая проверка (gnu11)"
	@fail=0; \
	for f in src/*.c; do \
	  printf "  %-28s " "$$f"; \
	  if clang -fsyntax-only -std=gnu11 -Wall -Wextra -Isrc \
	           `pkg-config --cflags yaml-0.1 libbpf libmicrohttpd` \
	           "$$f" 2>/tmp/_passible_err.txt; then \
	    echo "OK"; \
	  else \
	    echo "ОШИБКИ"; head -5 /tmp/_passible_err.txt; fail=1; \
	  fi; \
	done; \
	if pkg-config --exists libsystemd; then \
	  echo; echo "==> journal.c с -DHAVE_SYSTEMD"; \
	  printf "  %-28s " "src/journal.c"; \
	  if clang -fsyntax-only -std=gnu11 -Wall -Wextra -Isrc \
	           -DHAVE_SYSTEMD `pkg-config --cflags libsystemd` \
	           src/journal.c 2>/tmp/_passible_err.txt; then \
	    echo "OK"; \
	  else \
	    echo "ОШИБКИ"; head -5 /tmp/_passible_err.txt; fail=1; \
	  fi; \
	else \
	  echo; echo "==> libsystemd не найден — ветка HAVE_SYSTEMD не проверяется"; \
	fi; \
	rm -f /tmp/_passible_err.txt; \
	exit $$fail

# ===== очистка =====
clean:
	@rm -rf build $(SKEL_H) $(SKEL_H).tmp
	@echo "✅ build/ и скелет удалены"

dist-clean: clean
	@rm -f $(VMLINUX_H) $(VMLINUX_H).tmp
	@echo "✅ vmlinux.h удалён (пересоздастся при сборке)"

# ===== стиль =====
fmt:
	@clang-format -i --style=LLVM src/*.c src/*.h \
	  src/bpf/passible.bpf.c src/bpf/event.h tests/*.c tests/*.h
	@echo "✅ clang-format (LLVM) применён"

fmt-check:
	@clang-format --dry-run --Werror --style=LLVM \
	  src/*.c src/*.h src/bpf/passible.bpf.c src/bpf/event.h \
	  tests/*.c tests/*.h
	@echo "✅ стиль соответствует LLVM"

tidy: build
	@echo "==> clang-tidy"
	clang-tidy -p build src/*.c 2>&1 | tail -30
	@echo "✅ clang-tidy завершён"

# ===== зависимости =====
deps:
	@echo "========================================"
	@echo "  Зависимости passible"
	@echo "  Дистрибутив: $(DISTRO) ($(UNAME_M))"
	@echo "========================================"
	@echo ""
ifeq ($(DISTRO),arch)
	@echo "# Arch / Omarchy:"
	@echo "sudo pacman -S --needed clang llvm cmake make pkg-config \\"
	@echo "  libbpf libyaml libmicrohttpd bpf jq systemd"
	@echo ""
	@echo "# bpf даёт /usr/bin/bpftool (пакета 'bpftool' в Arch нет)"
else ifeq ($(DISTRO),debian)
	@echo "# Debian 12+ / Ubuntu 24.04+:"
	@echo "sudo apt-get update"
	@echo "sudo apt-get install --no-install-recommends \\"
	@echo "  clang llvm cmake make pkg-config libbpf-dev libyaml-dev \\"
	@echo "  libmicrohttpd-dev bpftool jq libsystemd-dev"
	@echo ""
	@echo "# Ubuntu 22.04 и старше: отдельного пакета bpftool нет, используйте"
	@echo "#   sudo apt-get install linux-tools-common linux-tools-\$$(uname -r)"
	@echo "# Внимание: libbpf в Ubuntu 22.04 (0.5) слишком старый, нужен >= 0.6"
else ifeq ($(DISTRO),fedora)
	@echo "# Fedora / RHEL 9+:"
	@echo "sudo dnf install --assumeyes \\"
	@echo "  clang llvm cmake make pkg-config libbpf-devel libyaml-devel \\"
	@echo "  libmicrohttpd-devel bpftool jq systemd-devel"
else ifeq ($(DISTRO),alpine)
	@echo "# Alpine:"
	@echo "sudo apk add clang llvm cmake make pkgconfig libbpf-dev yaml-dev \\"
	@echo "  libmicrohttpd-dev bpftool jq systemd-dev"
else
	@echo "# Неизвестный дистрибутив."
	@echo "# Требуются: clang, llvm, cmake, make, pkg-config, libbpf (>=0.6),"
	@echo "#            libyaml, bpftool, jq"
	@echo "# Пакет с bpftool ищите по имени 'bpftool' (или 'bpf' в Arch)."
endif
	@echo "========================================"
	@echo "  После установки: make"
	@echo "========================================"

# ===== справка =====
help:
	@echo "passible — Makefile"
	@echo ""
	@echo "  make            полная сборка (BPF → skeleton → userspace)"
	@echo "  make run        собрать и запустить демон (sudo)"
	@echo "  make check      проверка модулей без сборки BPF"
	@echo "  make clean      убрать build/ и скелет"
	@echo "  make dist-clean clean + vmlinux.h (после смены ядра)"
	@echo "  make fmt        clang-format --style=LLVM"
	@echo "  make fmt-check  проверить стиль без правки"
	@echo "  make tidy       clang-tidy"
	@echo "  make deps       команды установки зависимостей"
	@echo "  make deps-install установить зависимости (sudo)"
	@echo "  make help       эта справка"

# ===== установка зависимостей (sudo) =====
deps-install:
	@echo "==> Установка зависимостей для $(DISTRO) ($(UNAME_M)) (sudo)"
ifeq ($(DISTRO),arch)
	sudo pacman -S --needed clang llvm cmake make pkg-config libbpf libyaml libmicrohttpd bpf jq systemd
else ifeq ($(DISTRO),debian)
	sudo apt-get update
	sudo apt-get install --no-install-recommends clang llvm cmake make pkg-config libbpf-dev libyaml-dev libmicrohttpd-dev bpftool jq libsystemd-dev
else ifeq ($(DISTRO),fedora)
	sudo dnf install --assumeyes clang llvm cmake make pkg-config libbpf-devel libyaml-devel libmicrohttpd-devel bpftool jq systemd-devel
else ifeq ($(DISTRO),alpine)
	sudo apk add clang llvm cmake make pkgconfig libbpf-dev yaml-dev libmicrohttpd-dev bpftool jq systemd-dev
else
	@echo "Неизвестный дистрибутив. Установите вручную:"
	@echo "  clang, llvm, cmake, make, pkg-config, libbpf (>=0.6), libyaml, libmicrohttpd, bpftool, jq, systemd"
endif
	@echo "✅ Готово"
