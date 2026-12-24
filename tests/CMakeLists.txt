# Тесты passible: юнит (конфиг, фильтры, детектор, логирование) и
# интеграционный конвейер событий. Запуск: ctest --test-dir build.

add_executable(passible_tests
  test_main.c
  test_config.c
  test_netfilter.c
  test_procfilter.c
  test_detector.c
  test_logging.c
  test_pipeline.c
)

target_link_libraries(passible_tests PRIVATE passible_core)

# Тесты не должны падать на паниках libc — только на assert-проверках.
add_test(NAME passible_tests COMMAND passible_tests)
set_tests_properties(passible_tests PROPERTIES
  TIMEOUT 300
  ENVIRONMENT "PASSIBLE_TEST=1")