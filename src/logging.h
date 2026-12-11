int logging_init(const char *conf_path, const char *log_path);

void logging_alert(const char *event);

void logging_shutdown(void);
