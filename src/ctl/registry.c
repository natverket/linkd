#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kgabis/parson.h"
#include "rxi/log.h"

#include "registry.h"

// bound = registered method files (code), not user data
#define CTL_MAX_METHODS 32

static const struct ctl_method *m_tab[CTL_MAX_METHODS];
static int                      m_count = 0;

static int schema_ok(const char *text) {
  JSON_Value  *v    = text ? json_parse_string(text) : NULL;
  JSON_Object *o    = v ? json_value_get_object(v) : NULL;
  const char  *type = o ? json_object_get_string(o, "type") : NULL;
  int          ok   = type && !strcmp(type, "object");

  json_value_free(v);
  return ok;
}

void ctl_register(const struct ctl_method *m) {
  if (!m || !m->name || !m->description || !m->fn || !schema_ok(m->input_schema)) {
    fprintf(stderr, "ctl: bad method descriptor: %s\n", m && m->name ? m->name : "(null)");
    abort();
  }
  if (m_count >= CTL_MAX_METHODS) {
    log_error("ctl: method table full, dropping `%s`", m->name);
    return;
  }
  for (int i = 0; i < m_count; i++) {
    if (!strcmp(m_tab[i]->name, m->name)) return;
  }
  m_tab[m_count++] = m;
}

const struct ctl_method *ctl_lookup(const char *name) {
  int i;
  for (i = 0; i < m_count; i++) {
    if (!strcmp(m_tab[i]->name, name)) return m_tab[i];
  }
  return NULL;
}

int ctl_method_count(void) {
  return m_count;
}

const struct ctl_method *ctl_method_at(int i) {
  if (i < 0 || i >= m_count) return NULL;
  return m_tab[i];
}
