#ifndef __LINKD_RTRNL_H__
#define __LINKD_RTRNL_H__

#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>

// Netlink helpers that replace system("ip ...").
// All return 0 on failure-free completion, -1 on error (and log via rxi/log);
// kernel NAKs leave errno set to the kernel error.

#define RTNL_MAX_ADDR 32

struct rtnl_addr_info {
  int  family;      // AF_INET | AF_INET6
  int  prefixlen;
  char text[64];
};

struct rtnl_link_info {
  char                  name[IF_NAMESIZE];
  int                   index;
  unsigned int          flags;          // IFF_*
  int                   mtu;
  char                  hwaddr[64];     // "aa:bb:cc:dd:ee:ff", empty if none
  struct rtnl_addr_info addrs[RTNL_MAX_ADDR];
  int                   addr_n;
  int                   addr_truncated;
};

int rtnl_link_up(const char *ifname);
int rtnl_link_down(const char *ifname);
int rtnl_link_set_mtu(const char *ifname, int mtu);
int rtnl_link_set_hwaddr(const char *ifname, const char *hwaddr);

// address may be "10.0.0.1/24" or "2001:db8::1/64"; netmask is optional second arg for compat
int rtnl_addr_add(const char *ifname, const char *address, const char *netmask);
int rtnl_addr_del(const char *ifname, const char *address, const char *netmask);

int rtnl_route_add_default(const char *gateway, const char *ifname);
int rtnl_route_del_default(const char *gateway, const char *ifname);

// VLAN: create name type vlan id vlan_id with link rawdev (raw may be inferred from dot)
int rtnl_vlan_create(const char *name, const char *rawdev, int vlan_id);

// Bridge: create br with stp/vlan_aware, and enslave ports (space-separated)
// VRF: create an L3 master device bound to a routing table, and enslave
// interfaces to it. `table` is mandatory -- it is what actually separates the
// VRF's routes from main.
int rtnl_vrf_create(const char *name, uint32_t table);
int rtnl_vrf_add_port(const char *vrf, const char *port);

int rtnl_bridge_create(const char *name);
int rtnl_bridge_set_stp(const char *name, bool on);
int rtnl_bridge_set_vlan_aware(const char *name, bool on);
int rtnl_bridge_add_port(const char *br, const char *port);
int rtnl_bridge_del_port(const char *br, const char *port);

// Read path for the query tools. rtnl_link_query fills one interface;
// rtnl_links_query walks every interface. 0 on success, -1 on error.
int rtnl_link_query(const char *ifname, struct rtnl_link_info *out);
int rtnl_links_query(int (*on_link)(const struct rtnl_link_info *info, void *ud), void *ud);

#endif // __LINKD_RTRNL_H__
