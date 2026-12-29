#pragma once

int leeWindowRun(const char *page, const char *script, const char *rules, const char *cookieName,
                 const char *cookieValue, int smoke, int english);
void leeBringForward(void);
void leeStartupNotice(const char *text);
int leeChooseMount(char **value);
int leeDialog(const char *title, const char *text, const char *kind, const char *action,
              const char *initial, int english, char **value);
void leeShutdownProgress(const char *status);
void leeEndShutdown(const char *message);
