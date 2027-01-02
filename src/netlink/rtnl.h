#ifndef __LINKD_RTRNL_H__
#define __LINKD_RTRNL_H__

#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>

// Netlink helpers that replace system("ip ...").
// All return 0 on failure-free completion, -1 on error (and log via rxi/log);
// kernel NAKs leave errno set to the kernel error.

#define RTNL_MADDR_MAXLEN 18 // multicast address record payload (mac or ipv6)

struct rtnl_addr_info {
  int  family; // AF_INET | AF_INET6
  int  prefixlen;
  char text[64];
};

struct rtnl_link_info {
  char                   name[IF_NAMESIZE];
  int                    index;
  unsigned int           flags; // IFF_*
  int                    mtu;
  char                   hwaddr[64];    // "aa:bb:cc:dd:ee:ff", empty if none
  int                    type;          // ifi_type, ARPHRD_*
  unsigned int           txq_len;       // IFLA_TXQLEN
  unsigned int           group;         // IFLA_GROUP
  unsigned int           master_if;     // IFLA_MASTER ifindex, 0 = none
  unsigned int           link_if;       // IFLA_LINK ifindex (veth peer, parent), 0 = none
  int                    link_present;  // IFLA_LINK attribute present (value may be 0)
  int                    operstate;     // IFLA_OPERSTATE, -1 if absent
  int                    linkmode;      // IFLA_LINKMODE, -1 if absent
  char                   qdisc[16];     // IFLA_QDISC
  char                   broadcast[64]; // IFLA_BROADCAST text form
  struct rtnl_addr_info *addrs;         // owned per record; rtnl_link_info_release frees
  int                    addr_n;
  int                    addr_cap;
};

void rtnl_link_info_release(struct rtnl_link_info *info);

int rtnl_link_up(const char *ifname);
int rtnl_link_down(const char *ifname);
int rtnl_link_set_mtu(const char *ifname, int mtu);
int rtnl_link_set_hwaddr(const char *ifname, const char *hwaddr);

// address may be "10.0.0.1/24" or "2001:db8::1/64"; netmask is optional second arg for compat
int rtnl_addr_add(const char *ifname, const char *address, const char *netmask);
int rtnl_addr_del(const char *ifname, const char *address, const char *netmask);

// static-method address per inet.defn: IFA_BROADCAST from broadcast, peer
// pairs IFA_ADDRESS against IFA_LOCAL; scope -1 uses kernel-side defaults
int rtnl_addr_add_inet(
  const char *ifname,
  const char *address,
  const char *netmask,
  const char *broadcast,
  const char *peer,
  int         scope
);

int rtnl_scope_val(const char *arg, int *out);

int rtnl_route_add_default(const char *gateway, const char *ifname, int metric);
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

// routable address byte count; -1 for families this builder does not handle
int rtnl_addr_family_len(int family);

int rtnl_link_set_name(const char *ifname, const char *newname);

// "address[/prefixlen]" form; label/scope NULL/negative leave kernel defaults
int rtnl_addr_add_ex(const char *ifname, const char *address, const char *label, int scope);
int rtnl_addr_del_ex(const char *ifname, const char *address);

struct rtnl_addr_rec {
  unsigned int ifindex;
  int          family;
  int          prefixlen;
  int          scope; // RT_SCOPE_*
  unsigned int flags; // IFA_F_*
  int          proto; // IFA_PROTO, -1 if absent
  char         local[64];
  char         peer[64]; // IFA_ADDRESS when it differs from local
  char         broadcast[64];
  char         label[IF_NAMESIZE + 16];
  unsigned int valid_lft;
  unsigned int preferred_lft;
  int          has_cache;
};

// family AF_UNSPEC = all; 0 on success, -1 on error
int rtnl_addr_dump(int family, int (*on_addr)(const struct rtnl_addr_rec *, void *), void *ud);
// deletes every address on ifname; returns count, -1 on error
int rtnl_addr_flush(const char *ifname);

#define RTNL_MAX_NH 24 // ip route add nexthop count limit; excess is a usage error

struct rtnl_nh_rec {
  char         gateway[64];
  int          gw_family; // gateway family when it came from RTA_VIA; 0 for RTA_GATEWAY
  unsigned int oif;
  unsigned int weight; // rtnh_hops + 1
  int          onlink;
};

struct rtnl_route_rec {
  int                 family;
  int                 type;  // RTN_*
  int                 proto; // RTPROT_*
  int                 scope; // RT_SCOPE_*
  unsigned int        table;
  int                 dst_len;
  int                 src_len;
  int                 metric;    // RTA_PRIORITY, -1 if absent
  int                 pref;      // RTA_PREF, -1 if absent
  unsigned int        flags;     // rtm_flags (RTF_*/RTM_F_*)
  int                 uid;       // RTA_UID, -1 if absent
  int                 has_cache; // RTA_CACHEINFO present
  char                dst[64];   // empty = default (no RTA_DST)
  char                from[64];  // RTA_SRC text, empty if absent
  char                gateway[64];
  int                 gw_family; // gateway family when it came from RTA_VIA; 0 for RTA_GATEWAY
  char                prefsrc[64];
  unsigned int        oif;
  int                 nh_n;
  int                 nh_cap;
  struct rtnl_nh_rec *nh; // dump-side nexthops, grown per record; freed after the callback
};

// table 0 = RT_TABLE_UNSPEC (all)
int rtnl_route_dump(int family, unsigned int table, int (*on_route)(const struct rtnl_route_rec *, void *), void *ud);
int rtnl_route_get(
  int         family,
  const char *dst,
  const char *from,
  int (*on_route)(const struct rtnl_route_rec *, void *),
  void *ud
);

struct rtnl_route_req {
  int          family; // AF_INET | AF_INET6
  unsigned int table;
  int          type;    // RTN_*
  const char  *dst;     // "10.1.0.0/16" | "10.1.0.0" | NULL/"default"
  int          dst_len; // -1 = derive from dst
  const char  *via;
  int          via_family; // 0 = family; AF_INET/AF_INET6 mismatch -> RTA_VIA
  const char  *dev;
  const char  *src;    // RTA_PREFSRC
  int          metric; // -1 = unset

  // multipath: when nh_n > 0 the RTA_MULTIPATH block replaces via/dev/src
  struct rtnl_route_nh {
    const char *via;
    int         via_family; // 0 = family; mismatch -> RTA_VIA
    const char *dev;
    int         weight; // 0 = unset (rtnh_hops 0)
    int         onlink;
  } nh[RTNL_MAX_NH];
  int nh_n;
};

// cmd RTM_NEWROUTE | RTM_DELROUTE; flags e.g. NLM_F_CREATE|NLM_F_EXCL
int rtnl_route_modify(int cmd, int flags, const struct rtnl_route_req *req);

struct rtnl_neigh_rec {
  int          family;
  unsigned int ifindex;
  int          state; // NUD_*
  int          flags; // ndm_flags
  char         dst[64];
  char         lladdr[64];
};

// dev NULL = all interfaces
int rtnl_neigh_dump(int family, const char *dev, int (*on_neigh)(const struct rtnl_neigh_rec *, void *), void *ud);
// cmd RTM_NEWNEIGH | RTM_DELNEIGH; state NUD_*, lladdr NULL = none
int rtnl_neigh_modify(int cmd, int flags, const char *dev, const char *dst, const char *lladdr, int state);

// --- device creation: one newlink-with-kind-info builder for `ip link add`
// and the daemon's configure; strict acks (EEXIST surfaces) ---

// width of the kernel bond attribute table (bond_opts[] in rtnl.c, asserted)
#define RTNL_BOND_MAX_OPTS 29

struct rtnl_bond_opt {
  int      attr; // IFLA_BOND_*
  int      size; // payload bytes (1, 2, 4)
  uint32_t val;
};

struct rtnl_link_new {
  const char *name; // IFLA_IFNAME
  const char *kind; // IFLA_INFO_KIND
  const char *link; // parent for vlan/macvlan (IFLA_LINK)
  int         mtu;  // IFLA_MTU, 0 = unset

  int         vlan_id;               // 1..4094, 0 = unset
  uint32_t    macvlan_mode;          // MACVLAN_MODE_*, 0 = kernel default
  uint32_t    vrf_table;             // 0 = unset
  int         bridge_vlan_filtering; // -1 unset
  const char *veth_peer;             // IFLA_VETH_INFO peer name

  int         vxlan_id;       // -1 unset; kind vxlan requires it
  const char *vxlan_remote;   // IFLA_VXLAN_GROUP[6]
  const char *vxlan_local;    // IFLA_VXLAN_LOCAL[6]
  const char *vxlan_dev;      // underlay (IFLA_VXLAN_LINK)
  uint16_t    vxlan_port;     // dstport host order, 0 = default
  int         vxlan_ttl;      // -1 unset
  int         vxlan_tos;      // -1 unset
  int         vxlan_learning; // -1 unset
  int         vxlan_udp_csum; // -1 unset (IFLA_VXLAN_UDP_CSUM)
  uint32_t    vxlan_ageing;   // seconds, 0 = unset

  struct rtnl_bond_opt bond[RTNL_BOND_MAX_OPTS];
  int                  bond_n;

  const char *tunnel_remote; // gre/gretap IFLA_GRE_REMOTE (v4)
  const char *tunnel_local;  // IFLA_GRE_LOCAL
  int         tunnel_ttl;    // -1 unset
  int         tunnel_tos;    // -1 unset
};

// name matches iproute2 bond options; '-' and '_' are equivalent. "primary"
// and "active_slave" take device names. 0 ok, -1 invalid args or unknown
// option, -2 bad value, -3 device not found (errno set).
int rtnl_bond_opt_set(struct rtnl_link_new *cfg, const char *name, const char *value);

// validate a bond option name/value without a device: 0 ok, -1 unknown
// option, -2 bad value; device-name options pass on name alone
int rtnl_bond_opt_check(const char *name, const char *value);

// apply cfg->bond[] options to an existing bond device (bond_changelink)
int rtnl_bond_opts_set(const char *name, const struct rtnl_link_new *cfg);

// RTM_NEWLINK CREATE|EXCL; requires name and kind.
int rtnl_link_add(const struct rtnl_link_new *cfg);
int rtnl_link_del(const char *name);
// master NULL = nomaster (IFLA_MASTER 0)
int rtnl_link_set_master(const char *dev, const char *master);

// --- policy routing rules (RTM_NEWRULE/DELRULE/FRA_*) ---

struct rtnl_rule_rec {
  int          family;
  unsigned int priority; // FRA_PRIORITY
  int          action;   // frh action (FR_ACT_*)
  unsigned int flags;    // FIB_RULE_*
  unsigned int table;
  char         src[64]; // FRA_SRC, empty if absent
  int          src_len;
  char         dst[64]; // FRA_DST
  int          dst_len;
  char         iif[IF_NAMESIZE];
  char         oif[IF_NAMESIZE];
  int          l3mdev;      // FRA_L3MDEV != 0
  int          proto;       // FRA_PROTOCOL, -1 if absent
  int          goto_target; // FRA_GOTO, -1 if absent
  unsigned int fwmark;
  unsigned int fwmask;
  int          has_fwmark;
  int          has_fwmask;
};

// family AF_UNSPEC = all
int rtnl_rule_dump(int family, int (*on_rule)(const struct rtnl_rule_rec *, void *), void *ud);

struct rtnl_rule_req {
  int          family; // AF_INET | AF_INET6
  int          invert; // FIB_RULE_INVERT
  const char  *from;   // "addr[/len]" | NULL
  const char  *to;     // "addr[/len]" | NULL
  const char  *iif;
  const char  *oif;
  unsigned int table;
  int          has_table;
  int          action;   // FR_ACT_*; 0 = TO_TBL for add
  int          priority; // -1 unset
  uint32_t     fwmark;
  uint32_t     fwmask;
  int          has_fwmark;
  int          has_fwmask;
};

// cmd RTM_NEWRULE | RTM_DELRULE; flags e.g. NLM_F_CREATE|NLM_F_EXCL
int rtnl_rule_modify(int cmd, int flags, const struct rtnl_rule_req *req);

// --- multicast memberships (link list = /proc/net/dev_mcast, inet/inet6
// = RTM_GETMULTICAST with /proc/net/igmp[6] fallback when IFA_MC_USERS is
// absent; add/del = SIOCADDMULTI/SIOCDELMULTI ioctls) ---

struct rtnl_maddr_rec {
  unsigned int  ifindex;
  int           family; // AF_PACKET | AF_INET | AF_INET6
  int           bytelen;
  unsigned char addr[RTNL_MADDR_MAXLEN];
  unsigned int  users;
  int           st; // "static" feature (ioctl-joined)
};

// family AF_UNSPEC = all; records are sorted by ifindex, then
// AF_PACKET, AF_INET, AF_INET6 (iproute2 order)
int rtnl_maddr_dump(int family, int (*on_maddr)(const struct rtnl_maddr_rec *, void *), void *ud);
// join: hwaddr "aa:bb:cc:dd:ee:ff", exactly 6 bytes
int rtnl_maddr_modify(int join, int family, const char *dev, const char *hwaddr);

#endif // __LINKD_RTRNL_H__
