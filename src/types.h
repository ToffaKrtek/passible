#ifndef TYPES
#define TYPES

#define EXIT_WITH_ERROR -1
#define EXIT_OK 0
#define EXIT_FAIL 1

typedef enum {
  PASSIBLE_LOG_LEVEL_ERROR = 0,
  PASSIBLE_LOG_LEVEL_WARNING = 1,
  PASSIBLE_LOG_LEVEL_INFO = 2,
  PASSIBLE_LOG_LEVEL_DEBUG = 3,
} passible_log_level;

#endif // !TYPES
