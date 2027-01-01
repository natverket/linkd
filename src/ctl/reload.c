#define _GNU_SOURCE

#include <string.h>

#include "kgabis/parson.h"
#include "rxi/log.h"

#include "config/daemon.h"
#include "config/ifaces.h"
#include "configure.h"
#include "ctl.h"
#include "dhcp.h"
#include "netlink/netlink.h"
#include "registry.h"
#include "util/config.h"

static int count_ifaces(void) {
  int n = 0;
  for (struct linkd_iface *c = ifaces_list(); c; c = c->next) n++;
  return n;
}

// old-model stanza with deletion rights, absent from the reloaded model
static int stanza_dropped(const struct linkd_iface *cur) {
  return iface_owns_device(cur) && !ifaces_find(cur->name);
}

// underlay device of a stanza: vxlan-physdev, vlan-raw-device; pending when
// it is itself a dropped stanza
static int underlay_dropped(const struct linkd_iface *old, const struct linkd_iface *cur) {
  const char               *under = cur->vxlan_physdev ? cur->vxlan_physdev : cur->vlan_raw_device;
  const struct linkd_iface *o;

  if (!under) return 0;
  for (o = old; o; o = o->next)
    if (o != cur && !strcmp(o->name, under) && stanza_dropped(o)) return 1;
  return 0;
}

// pass 0: stanzas with pending underlay; pass 1: the rest
static void remove_dropped_stanzas(struct linkd_iface *old) {
  struct linkd_iface *cur;
  int                 pass;

  for (pass = 0; pass < 2; pass++) {
    for (cur = old; cur; cur = cur->next) {
      int dependent;
      if (!stanza_dropped(cur)) continue;
      dependent = underlay_dropped(old, cur);
      if (pass == 0 && !dependent) continue;
      if (pass == 1 && dependent) continue;
      log_info("ctl: reload: %s stanza dropped, device removed", cur->name);
      iface_teardown_removed(cur);
    }
  }
}

// dropped stanzas: devices removed before the re-apply
// re-apply idempotent: absent devices, already-applied state
static JSON_Value *h_reload(const JSON_Value *params, int *err_code, const char **err_msg) {
  const struct linkd_daemon_cfg *dcfg;
  const char                    *config_path = ctl_config_path();
  struct linkd_iface            *old;

  (void)params;
  log_info("ctl: reload start, old list has %d", count_ifaces());
  dhcp_stop_all();
  old = ifaces_detach();

  // failed load: no removals
  if (daemon_cfg_load(config_path) != CFG_RET_OK) {
    log_error("ctl: reload: failed to reload daemon configuration");
    *err_code = -32000;
    *err_msg  = "daemon configuration error";
    ifaces_free_list(old);
    return NULL;
  }
  dcfg = daemon_cfg();
  if (load_namespace("interfaces", dcfg->iface, dcfg->iface_n) < 0) {
    log_error("ctl: reload: failed to reload interface configuration");
    *err_code = -32000;
    *err_msg  = "interface configuration error";
    ifaces_free_list(old);
    return NULL;
  }

  remove_dropped_stanzas(old);
  ifaces_free_list(old);
  nl_apply_configured();
  log_info("ctl: reload done, new list has %d", count_ifaces());
  return NULL; // default {"resultType":"complete"}
}

static const struct ctl_method method_reload = {
  "reload",
  "Reload configuration",
  "Re-read all configuration and reconfigure every interface toward it.",
  "{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false,"
  "\"description\":\"No arguments.\"}",
  h_reload,
};

__attribute__((constructor)) static void register_reload(void) {
  ctl_register(&method_reload);
}
