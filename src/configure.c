#define _GNU_SOURCE

#include <errno.h>
#include <net/if.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "rxi/log.h"

#include "config/ifaces.h"
#include "configure.h"
#include "dhcp.h"
#include "netlink/rtnl.h"

static int run_hook(const char *cmd) {
  if (!cmd || !*cmd) return 0;
  log_info("configure: hook: %s", cmd);
  if (system(cmd) != 0) {
    log_warn("configure: hook `%s` failed", cmd);
    return -1;
  }
  return 0;
}

// stanza bond options into builder attributes; rtnl_bond_opt_set logs reasons
static int bond_opts_into(struct rtnl_link_new *cfg, const struct linkd_iface *iface) {
  char num[16];

  if (iface->bond_mode && rtnl_bond_opt_set(cfg, "mode", iface->bond_mode) != 0) return -1;
  if (iface->bond_miimon >= 0) {
    snprintf(num, sizeof(num), "%d", iface->bond_miimon);
    if (rtnl_bond_opt_set(cfg, "miimon", num) != 0) return -1;
  }
  if (iface->bond_primary && rtnl_bond_opt_set(cfg, "primary", iface->bond_primary) != 0) return -1;
  for (const struct iface_bond_opt *o = iface->bond_opts; o; o = o->next)
    if (rtnl_bond_opt_set(cfg, o->name, o->value) != 0) return -1;
  return 0;
}

// space-separated member list, bond-slaves style ("none" and absent
// devices are no-ops)
static void bond_for_each_slave(const char *slaves, const char *bond) {
  char *list = strdup(slaves);
  if (!list) return;
  char *tok = strtok(list, " \t");
  while (tok) {
    if (strcasecmp(tok, "none") != 0 && if_nametoindex(tok) != 0) {
      if (rtnl_link_set_master(tok, bond) != 0)
        log_warn("configure: enslave %s to %s failed: %s", tok, bond ? bond : "none", strerror(errno));
      else if (bond)
        rtnl_link_up(tok);
    }
    tok = strtok(NULL, " \t");
  }
  free(list);
}

// stanza-created devices on teardown; absent is not an error (boot reconcile,
// repeated events)
static void iface_del_created(const char *ifname) {
  if (!if_nametoindex(ifname)) return;
  if (rtnl_link_del(ifname) != 0) log_error("configure: delete %s failed: %s", ifname, strerror(errno));
}

void iface_configure(const char *ifname) {
  struct linkd_iface *iface = ifaces_find(ifname);
  if (!iface) return;

  if (iface->pre_up && run_hook(iface->pre_up) != 0) return;

  if (iface->vlan_id >= 0) {
    const char *raw = iface->vlan_raw_device;
    char        tmp[IF_NAMESIZE];
    if (!raw) {
      char *dot = strrchr(iface->name, '.');
      if (dot) {
        size_t len = (size_t)(dot - iface->name);
        if (len < sizeof(tmp)) {
          memcpy(tmp, iface->name, len);
          tmp[len] = '\0';
          raw      = tmp;
        }
      }
    }
    if (raw) {
      log_info("configure: %s vlan %d on %s", ifname, iface->vlan_id, raw);
      rtnl_vlan_create(ifname, raw, iface->vlan_id);
    }
  }

  if (iface_is_vrf(iface)) {
    log_info("configure: %s vrf table %d", ifname, iface->vrf_table);
    rtnl_vrf_create(ifname, (uint32_t)iface->vrf_table);
  }

  if (iface_is_dummy(iface)) {
    struct rtnl_link_new cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.name = ifname;
    cfg.kind = "dummy";
    if (!if_nametoindex(ifname)) {
      log_info("configure: %s dummy", ifname);
      if (rtnl_link_add(&cfg) != 0) {
        log_error("configure: %s dummy create failed: %s", ifname, strerror(errno));
        return;
      }
    }
  }

  if (iface_is_bond(iface)) {
    struct rtnl_link_new cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.name = ifname;
    cfg.kind = "bond";
    if (bond_opts_into(&cfg, iface) != 0) return;
    if (!if_nametoindex(ifname)) {
      log_info("configure: %s bond", ifname);
      if (rtnl_link_add(&cfg) != 0) {
        log_error("configure: %s bond create failed: %s", ifname, strerror(errno));
        return;
      }
    } else if (cfg.bond_n > 0 && rtnl_bond_opts_set(ifname, &cfg) != 0) {
      log_error("configure: %s bond options failed: %s", ifname, strerror(errno));
      return;
    }
    if (iface->bond_slaves) bond_for_each_slave(iface->bond_slaves, ifname);
  }

  if (iface_is_vxlan(iface)) {
    struct rtnl_link_new cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.name           = ifname;
    cfg.kind           = "vxlan";
    cfg.vxlan_id       = iface->vxlan_id;
    cfg.vxlan_local    = iface->vxlan_local_addr;
    cfg.vxlan_remote   = iface->vxlan_remote_addr;
    cfg.vxlan_dev      = iface->vxlan_dev;
    cfg.vxlan_port     = (uint16_t)(iface->vxlan_port ? iface->vxlan_port : 4789); // ifupdown2 default
    cfg.vxlan_ttl      = iface->vxlan_ttl;
    cfg.vxlan_learning = iface->vxlan_learning;
    if (!if_nametoindex(ifname)) {
      log_info("configure: %s vxlan id %d", ifname, iface->vxlan_id);
      if (rtnl_link_add(&cfg) != 0) {
        log_error("configure: %s vxlan create failed: %s", ifname, strerror(errno));
        return;
      }
    }
  }

  if (iface_is_bridge(iface)) {
    log_info("configure: %s bridge (ports %s)", ifname, iface->bridge_ports ? iface->bridge_ports : "(none)");
    rtnl_bridge_create(ifname);
    if (iface->bridge_stp) {
      bool on = !strcasecmp(iface->bridge_stp, "on") || !strcasecmp(iface->bridge_stp, "yes");
      rtnl_bridge_set_stp(ifname, on);
    }
    if (iface->bridge_vlan_aware >= 0) {
      rtnl_bridge_set_vlan_aware(ifname, iface->bridge_vlan_aware);
    }
    if (iface->bridge_ports && strcasecmp(iface->bridge_ports, "none") != 0) {
      char *ports = strdup(iface->bridge_ports);
      char *tok   = strtok(ports, " \t");
      while (tok) {
        if (strcasecmp(tok, "none") == 0) {
          tok = strtok(NULL, " \t");
          continue;
        }
        rtnl_bridge_add_port(ifname, tok);
        rtnl_link_up(tok);
        tok = strtok(NULL, " \t");
      }
      free(ports);
    }
  }

  // VRF entry flushes addrs: enslave first
  if (iface->vrf_master) {
    rtnl_vrf_add_port(iface->vrf_master, ifname);
  }

  // legacy slave-side bond form: join the named bond before coming up
  if (iface->bond_master) {
    if (rtnl_link_set_master(ifname, iface->bond_master) != 0) {
      log_error("configure: %s enslave to %s failed: %s", ifname, iface->bond_master, strerror(errno));
      return;
    }
  }

  log_info("configure: link up %s", ifname);
  rtnl_link_up(ifname);

  if (iface_method_is(iface, "dhcp")) {
    if (dhcp_start(ifname) != 0) log_error("configure: dhcp failed for %s", ifname);
  }
  if (!iface_method_is(iface, "manual")) {
    for (struct iface_addr *a = iface->addrs; a; a = a->next) {
      log_info("configure: addr %s dev %s", a->address, ifname);
      rtnl_addr_add(ifname, a->address, a->netmask);
    }
  }
  if (iface->gateway) {
    log_info("configure: gateway %s via %s", iface->gateway, ifname);
    rtnl_route_add_default(iface->gateway, ifname);
  }
  if (iface->mtu) rtnl_link_set_mtu(ifname, iface->mtu);
  if (iface->hwaddress) rtnl_link_set_hwaddr(ifname, iface->hwaddress);
  if (iface->post_up) run_hook(iface->post_up);
}

// kernel flushes addrs/routes on link-down; deleting a master releases members
// remove_device: dropped stanza, kind device deleted
static void iface_down(const struct linkd_iface *iface, int remove_device) {
  const char *ifname = iface->name;

  if (iface->pre_down && run_hook(iface->pre_down) != 0) return;
  dhcp_stop(ifname);
  rtnl_link_down(ifname);
  if (iface_is_bond(iface)) {
    if (iface->bond_slaves) bond_for_each_slave(iface->bond_slaves, NULL);
    iface_del_created(ifname);
  } else if (iface_is_vxlan(iface)) {
    iface_del_created(ifname);
  } else if (remove_device && iface_is_kind_device(iface)) {
    iface_del_created(ifname);
  }
  if (iface->post_down) run_hook(iface->post_down);
}

void iface_teardown(const char *ifname) {
  struct linkd_iface *iface = ifaces_find(ifname);
  if (iface) iface_down(iface, 0);
}

void iface_teardown_removed(const struct linkd_iface *iface) {
  if (iface) iface_down(iface, 1);
}
