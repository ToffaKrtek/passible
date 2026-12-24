cmake_minimum_required(VERSION 3.19)
project(passible C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -g -O2")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(PASSIBLE_BUILD_TESTS "Build unit/integration tests" ON)
option(PASSIBLE_BUILD_BPF "Compile eBPF object and generate skeleton" ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(libbpf REQUIRED IMPORTED_TARGET libbpf)
pkg_check_modules(libyaml REQUIRED IMPORTED_TARGET yaml-0.1)
pkg_check_modules(SYSTEMD IMPORTED_TARGET libsystemd)
pkg_check_modules(MICROHTTPD REQUIRED IMPORTED_TARGET libmicrohttpd)

include(GNUInstallDirs)

# --- BPF target arch (libbpf требует __TARGET_ARCH_x86, а не x86_64) ---
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  set(BPF_ARCH "x86")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
  set(BPF_ARCH "arm64")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "armv7")
  set(BPF_ARCH "arm")
else()
  set(BPF_ARCH "${CMAKE_SYSTEM_PROCESSOR}")
endif()

set(BPF_SRC ${CMAKE_CURRENT_SOURCE_DIR}/src/bpf/passible.bpf.c)
set(BPF_OBJ ${CMAKE_CURRENT_BINARY_DIR}/passible.bpf.o)

if(PASSIBLE_BUILD_BPF)
  if(NOT EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/src/bpf/vmlinux.h)
    message(FATAL_ERROR
      "src/bpf/vmlinux.h отсутствует. Сгенерируйте его: "
      "bpftool btf dump file /sys/kernel/btf/vmlinux format c "
      "> src/bpf/vmlinux.h (или соберите через make build)")
  endif()

  add_custom_command(
    OUTPUT ${BPF_OBJ}
    COMMAND clang -g -O2 -target bpf -D__TARGET_ARCH_${BPF_ARCH} -I ${CMAKE_CURRENT_SOURCE_DIR}/src/bpf -c ${BPF_SRC} -o ${BPF_OBJ}
    DEPENDS ${BPF_SRC}
    COMMENT "Compiling eBPF object (arch=${BPF_ARCH})"
  )
  add_custom_target(passible_bpf ALL DEPENDS ${BPF_OBJ})
endif()

# --- userspace-ядро: всё, кроме точки входа и загрузчика eBPF ---
set(PASSIBLE_CORE_SOURCES
  src/comm.c
  src/config.c
  src/detector.c
  src/error.c
  src/event_handler.c
  src/journal.c
  src/logging.c
  src/log_level.c
  src/metrics.c
  src/netfilter.c
  src/procfilter.c
  src/server.c
)

add_library(passible_core STATIC ${PASSIBLE_CORE_SOURCES})
target_include_directories(passible_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(passible_core PUBLIC
  PkgConfig::libyaml m PkgConfig::MICROHTTPD)

if(SYSTEMD_FOUND)
  target_compile_definitions(passible_core PUBLIC HAVE_SYSTEMD)
  target_link_libraries(passible_core PUBLIC PkgConfig::SYSTEMD)
  message(STATUS "passible: building with systemd/journald support")
else()
  message(STATUS "passible: libsystemd not found — journald backend disabled")
endif()

add_executable(passible
  src/main.c
  src/bpf_loader.c
)
target_link_libraries(passible PRIVATE passible_core PkgConfig::libbpf)
if(PASSIBLE_BUILD_BPF)
  add_dependencies(passible passible_bpf)
endif()

# --- тесты ---
if(PASSIBLE_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

# --- установка (FHS) ---
set(SYSTEMD_UNIT_DIR "${CMAKE_INSTALL_LIBDIR}/systemd/system"
    CACHE PATH "Directory for systemd unit files")

install(TARGETS passible RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/etc/passible/conf.yml.example
        DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/passible)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/packaging/systemd/passible.service
        DESTINATION ${SYSTEMD_UNIT_DIR})
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/packaging/logrotate/passible.logrotate
        DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/logrotate.d
        RENAME passible)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/man/passible.1
        DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/man/passible.conf.5
        DESTINATION ${CMAKE_INSTALL_MANDIR}/man5)

