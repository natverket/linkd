#define _GNU_SOURCE

#include <net/if.h>
#include <string.h>

#include "kgabis/parson.h"
#include "rxi/log.h"

#include "config/ifaces.h"
#include "configure.h"
#include "registry.h"

// ifup(8): apply one stanza; 0 done or already up, -1 undefined, -2 absent,
// 1 procedure failed (pre-up abort or hook failure)
static int up_one(const char *name) {
  char                renamed[IF_NAMESIZE];
  struct linkd_iface *iface;

  // do_rename precedes interface selection (ifupdown 0.8.41 main.c)
  name = configure_rename_apply(name, renamed, sizeof(renamed));
  if (!name) return 1;

  iface = ifaces_find(name);

  if (!iface) return -1;
  if (iface_is_applied(name)) return 0;
  if (!if_nametoindex(name) && !iface_owns_device(iface)) return -2;
  return iface_configure(name) == 0 ? 0 : 1;
}

static JSON_Value *h_iface_up(const JSON_Value *params, int *err_code, const char **err_msg) {
  const JSON_Object *params_obj = params ? json_value_get_object(params) : NULL;
  const char        *name;
  int                worst = 0;

  if (params_obj && json_object_get_boolean(params_obj, "all") == 1) {
    // ifup -a: every auto stanza in definition order; runs past failures,
    // overall status is the first error (ifup(8), observed 0.8.37)
    for (struct linkd_iface *cur = ifaces_list(); cur; cur = cur->next) {
      int rc;
      if (!(cur->auto_flag & IFACE_AUTO)) continue;
      rc = up_one(cur->name);
      if (rc != 0 && worst == 0) worst = (rc == -2) ? 1 : rc;
    }
    if (worst != 0) {
      *err_code = -32000;
      *err_msg  = "bring-up failed";
      return NULL;
    }
    return NULL;
  }

  name = params_obj ? json_object_get_string(params_obj, "iface") : NULL;
  if (!name || !*name) {
    *err_code = -32602;
    *err_msg  = "iface or all required";
    return NULL;
  }
  switch (up_one(name)) {
  case 0:
    return NULL;
  case -1:
    *err_code = -32000;
    *err_msg  = "iface not defined";
    return NULL;
  case -2:
    *err_code = -32000;
    *err_msg  = "interface absent";
    return NULL;
  }
  *err_code = -32000;
  *err_msg  = "bring-up failed";
  return NULL;
}

static const struct ctl_method method_iface_up = {
  "iface.up",
  "Bring an interface up",
  "Run the stanza bring-up procedure: pre-up hooks, device, link, addressing, DHCP, post-up hooks.",
  "{\"type\":\"object\",\"properties\":{"
  "\"iface\":{\"type\":\"string\",\"description\":\"interface name\"},"
  "\"all\":{\"type\":\"boolean\",\"description\":\"apply every auto stanza, definition order\"}"
  "},\"additionalProperties\":false}",
  h_iface_up,
};

__attribute__((constructor)) static void register_iface_up(void) {
  ctl_register(&method_iface_up);
}
