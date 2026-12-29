#ifndef __LINKD_CTL_REGISTRY_H__
#define __LINKD_CTL_REGISTRY_H__

#include "kgabis/parson.h"

// Method descriptors, registered from per-file constructors (one file per
// method). Handler contract: on success return the result value, or NULL for
// the default {"resultType":"complete"}; on failure return NULL with
// *err_code set to a JSON-RPC error code and *err_msg to a static string.

typedef JSON_Value *(*ctl_handler_fn)(const JSON_Value *params,
                                      int *err_code, const char **err_msg);

struct ctl_method {
  const char     *name;
  const char     *title;        // optional, omitted from discover when NULL
  const char     *description;
  const char     *input_schema; // REQUIRED JSON Schema text, MCP tool shape
  ctl_handler_fn  fn;
};

// Drop and log if the table is full. First registration of a name wins.
// A missing or malformed input_schema is a programming error: abort at
// startup rather than serve a diverging schema.
void ctl_register(const struct ctl_method *m);

const struct ctl_method *ctl_lookup(const char *name);
int ctl_method_count(void);
const struct ctl_method *ctl_method_at(int i); // NULL out of range

#endif // __LINKD_CTL_REGISTRY_H__
