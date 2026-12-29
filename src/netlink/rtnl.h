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
  int                   type;           // ifi_type, ARPHRD_*
  unsigned int          txq_len;        // IFLA_TXQLEN
  unsigned int          group;          // IFLA_GROUP
  unsigned int          master_if;      // IFLA_MASTER ifindex, 0 = none
  unsigned int          link_if;        // IFLA_LINK ifindex (veth peer, parent), 0 = none
  int                   operstate;      // IFLA_OPERSTATE, -1 if absent
  int                   linkmode;       // IFLA_LINKMODE, -1 if absent
  char                  qdisc[16];      // IFLA_QDISC
  char                  broadcast[64];  // IFLA_BROADCAST text form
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

// --- tool paths (ip, route): strict acks, kernel errno on NAK incl. EEXIST ---

int rtnl_link_set_name(const char *ifname, const char *newname);

// "address[/prefixlen]" form; label/scope NULL/negative leave kernel defaults
int rtnl_addr_add_ex(const char *ifname, const char *address,
    const char *label, int scope);
int rtnl_addr_del_ex(const char *ifname, const char *address);

struct rtnl_addr_rec {
  unsigned int    ifindex;
  int             family;
  int             prefixlen;
  int             scope;            // RT_SCOPE_*
  unsigned int    flags;            // IFA_F_*
  int             proto;            // IFA_PROTO, -1 if absent
  char            local[64];
  char            peer[64];         // IFA_ADDRESS when it differs from local
  char            broadcast[64];
  char            label[IF_NAMESIZE + 16];
  unsigned int    valid_lft;
  unsigned int    preferred_lft;
  int             has_cache;
};

// family AF_UNSPEC = all; 0 on success, -1 on error
int rtnl_addr_dump(int family,
    int (*on_addr)(const struct rtnl_addr_rec *, void *), void *ud);
// deletes every address on ifname; returns count, -1 on error
int rtnl_addr_flush(const char *ifname);

#define RTNL_MAX_NH 24

struct rtnl_nh_rec {
  char            gateway[64];
  unsigned int    oif;
  unsigned int    weight;           // rtnh_hops + 1
  int             onlink;
};

struct rtnl_route_rec {
  int             family;
  int             type;             // RTN_*
  int             proto;            // RTPROT_*
  int             scope;            // RT_SCOPE_*
  unsigned int    table;
  int             dst_len;
  int             src_len;
  int             metric;           // RTA_PRIORITY, -1 if absent
  int             pref;             // RTA_PREF, -1 if absent
  unsigned int    flags;            // rtm_flags (RTF_*/RTM_F_*)
  int             uid;              // RTA_UID, -1 if absent
  int             has_cache;        // RTA_CACHEINFO present
  char            dst[64];          // empty = default (no RTA_DST)
  char            from[64];         // RTA_SRC text, empty if absent
  char            gateway[64];
  char            prefsrc[64];
  unsigned int    oif;
  int             nh_n;
  struct rtnl_nh_rec nh[RTNL_MAX_NH];
};

// table 0 = RT_TABLE_UNSPEC (all)
int rtnl_route_dump(int family, unsigned int table,
    int (*on_route)(const struct rtnl_route_rec *, void *), void *ud);
int rtnl_route_get(int family, const char *dst, const char *from,
    int (*on_route)(const struct rtnl_route_rec *, void *), void *ud);

struct rtnl_route_req {
  int             family;           // AF_INET | AF_INET6
  unsigned int    table;
  int             type;             // RTN_*
  const char      *dst;             // "10.1.0.0/16" | "10.1.0.0" | NULL/"default"
  int             dst_len;          // -1 = derive from dst
  const char      *via;
  const char      *dev;
  const char      *src;             // RTA_PREFSRC
  int             metric;           // -1 = unset
};

// cmd RTM_NEWROUTE | RTM_DELROUTE; flags e.g. NLM_F_CREATE|NLM_F_EXCL
int rtnl_route_modify(int cmd, int flags, const struct rtnl_route_req *req);

struct rtnl_neigh_rec {
  int             family;
  unsigned int    ifindex;
  int             state;            // NUD_*
  int             flags;            // ndm_flags
  char            dst[64];
  char            lladdr[64];
};

// dev NULL = all interfaces
int rtnl_neigh_dump(int family, const char *dev,
    int (*on_neigh)(const struct rtnl_neigh_rec *, void *), void *ud);
// cmd RTM_NEWNEIGH | RTM_DELNEIGH; state NUD_*, lladdr NULL = none
int rtnl_neigh_modify(int cmd, int flags, const char *dev, const char *dst,
    const char *lladdr, int state);

#endif // __LINKD_RTRNL_H__
