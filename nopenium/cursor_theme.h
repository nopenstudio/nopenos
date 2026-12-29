#ifndef NOPENIUM_CURSOR_THEME_H
#define NOPENIUM_CURSOR_THEME_H

#include "cursor.h"

struct npi_cursor_theme;
struct npi_cursor_theme *npi_cursor_theme_open(const char *root);
void npi_cursor_theme_close(struct npi_cursor_theme *);
int npi_cursor_theme_fd(const struct npi_cursor_theme *);
uint64_t npi_cursor_theme_tick(struct npi_cursor_theme *, struct npi_cursor_policy *,
                               uint64_t now, unsigned dpi, unsigned refresh);
void npi_cursor_theme_receive(struct npi_cursor_theme *, struct npi_cursor_view *);

#endif
