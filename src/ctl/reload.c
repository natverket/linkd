#define _GNU_SOURCE

#include "kgabis/parson.h"
#include "rxi/log.h"

#include "config/daemon.h"
#include "config/ifaces.h"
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

// Re-read both config layers, then run the startup apply path. Idempotent:
// configure/teardown tolerate already-applied state.
static JSON_Value *h_reload(const JSON_Value *params, int *err_code, const char **err_msg) {
  const struct linkd_daemon_cfg *dcfg;
  const char                    *config_path = ctl_config_path();

  (void)params;
  log_info("ctl: reload start, old list has %d", count_ifaces());
  dhcp_stop_all();
  ifaces_free();

  if (daemon_cfg_load(config_path) != CFG_RET_OK) {
    log_error("ctl: reload: failed to reload daemon configuration");
    *err_code = -32000;
    *err_msg  = "daemon configuration error";
    return NULL;
  }
  dcfg = daemon_cfg();
  if (load_namespace("interfaces", dcfg->iface, dcfg->iface_n) < 0) {
    log_error("ctl: reload: failed to reload interface configuration");
    *err_code = -32000;
    *err_msg  = "interface configuration error";
    return NULL;
  }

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
