#define _GNU_SOURCE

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

// kernel flushes addrs/routes on link-down; only client+hooks need action
void iface_teardown(const char *ifname) {
  struct linkd_iface *iface = ifaces_find(ifname);
  if (!iface) return;

  if (iface->pre_down && run_hook(iface->pre_down) != 0) return;
  dhcp_stop(ifname);
  rtnl_link_down(ifname);
  if (iface->post_down) run_hook(iface->post_down);
}
