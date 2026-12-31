#define _GNU_SOURCE

#include <string.h>

#include "kgabis/parson.h"
#include "rxi/log.h"

#include "config/ifaces.h"
#include "configure.h"
#include "registry.h"

// ifdown(8): 0 torn down, 1 defined but not configured (exit 0 upstream),
// -1 undefined (exit 1 upstream)
static int down_one(const char *name) {
  if (!ifaces_find(name)) return -1;
  if (!iface_is_applied(name)) return 1;
  iface_teardown(name);
  return 0;
}

static JSON_Value *h_iface_down(const JSON_Value *params, int *err_code, const char **err_msg) {
  const JSON_Object *params_obj = params ? json_value_get_object(params) : NULL;
  const char        *name;

  if (params_obj && json_object_get_boolean(params_obj, "all") == 1) {
    // ifdown -a: applied set in insertion order; loopback included (observed
    // 0.8.37: -a takes lo down)
    iface_down_all();
    return NULL;
  }

  name = params_obj ? json_object_get_string(params_obj, "iface") : NULL;
  if (!name || !*name) {
    *err_code = -32602;
    *err_msg  = "iface or all required";
    return NULL;
  }
  switch (down_one(name)) {
  case 0:
    return NULL;
  case 1: {
    JSON_Value  *result = json_value_init_object();
    JSON_Object *obj    = json_value_get_object(result);
    json_object_set_string(obj, "resultType", "complete");
    json_object_set_string(obj, "status", "not-configured");
    return result;
  }
  }
  *err_code = -32000;
  *err_msg  = "unknown interface";
  return NULL;
}

static const struct ctl_method method_iface_down = {
  "iface.down",
  "Bring an interface down",
  "Run the stanza tear-down procedure: pre-down hooks, DHCP stop, link down, device removal.",
  "{\"type\":\"object\",\"properties\":{"
  "\"iface\":{\"type\":\"string\",\"description\":\"interface name\"},"
  "\"all\":{\"type\":\"boolean\",\"description\":\"tear down the configured set\"}"
  "},\"additionalProperties\":false}",
  h_iface_down,
};

__attribute__((constructor)) static void register_iface_down(void) {
  ctl_register(&method_iface_down);
}
