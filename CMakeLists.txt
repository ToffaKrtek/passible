cmake_minimum_required(VERSION 3.19)
project(passible C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -g -O2")

find_package(PkgConfig REQUIRED)
pkg_check_modules(libbpf REQUIRED IMPORTED_TARGET libbpf)
pkg_check_modules(libyaml REQUIRED IMPORTED_TARGET yaml-0.1)
pkg_check_modules(SYSTEMD IMPORTED_TARGET libsystemd)
pkg_check_modules(MICROHTTPD REQUIRED IMPORTED_TARGET libmicrohttpd)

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

add_custom_command(
  OUTPUT ${BPF_OBJ}
  COMMAND clang -g -O2 -target bpf -D__TARGET_ARCH_${BPF_ARCH} -I ${CMAKE_CURRENT_SOURCE_DIR}/src/bpf -c ${BPF_SRC} -o ${BPF_OBJ}
  DEPENDS ${BPF_SRC}
  COMMENT "Compiling eBPF object (arch=${BPF_ARCH})"
)

add_executable(passible
  src/main.c
  src/config.c
  src/bpf_loader.c
  src/event_handler.c
  src/logging.c
  src/comm.c
  src/log_level.c
  src/journal.c
  src/netfilter.c
  src/detector.c
  src/procfilter.c
  src/server.c
  src/metrics.c
)

target_include_directories(passible PRIVATE src)
target_link_libraries(passible PRIVATE PkgConfig::libbpf PkgConfig::libyaml m PkgConfig::MICROHTTPD)

if(SYSTEMD_FOUND)
  target_compile_definitions(passible PRIVATE HAVE_SYSTEMD)
  target_link_libraries(passible PRIVATE PkgConfig::SYSTEMD)
  message(STATUS "passible: building with systemd/journald support")
else()
  message(STATUS "passible: libsystemd not found — journald backend disabled")
endif()

# --- чтобы BPF_OBJ реально собирался и клался рядом с бинарём ---
add_dependencies(passible passible_bpf)
add_custom_target(passible_bpf ALL DEPENDS ${BPF_OBJ})
#install(TARGETS passible DESTINATION bin)
#install(FILES etc/passible/conf.yml DESTINATION etc/passible)
