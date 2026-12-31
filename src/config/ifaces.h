#ifndef __LINKD_CONFIG_IFACES_H__
#define __LINKD_CONFIG_IFACES_H__

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "finwo/cnfparse.h"

// /etc/network/interfaces model; v4 and v6 everywhere.

struct iface_addr {
  char              *address; // "192.168.1.1/24" or "2001:db8::1/64"
  char              *netmask; // v4 only, optional
  struct iface_addr *next;
};

// one bond-* family option; name is the kernel attribute with the
// bond- prefix stripped ("xmit_hash_policy" == "xmit-hash-policy")
struct iface_bond_opt {
  char                  *name;
  char                  *value;
  struct iface_bond_opt *next;
};

// one hook command; up/down alias onto post-up/pre-down, file order kept (interfaces(5))
struct iface_hook {
  char              *cmd;
  struct iface_hook *next;
};

// stanza option for IF_<OPTION> env; all recorded, unknown included (interfaces(5))
struct iface_option {
  char                *name;  // as written
  char                *value; // args joined by single spaces
  struct iface_option *next;
};

// auto_flag bits (ifup(8) -a class semantics)
#define IFACE_AUTO    1 // auto|allow-auto class (ifup(8) -a)
#define IFACE_HOTPLUG 2 // allow-hotplug class (ifup(8) -a)

struct linkd_iface {
  char                *name;
  char                *method; // static|dhcp|loopback|manual; NULL = static
  char                *family; // inet|inet6|NULL
  struct iface_addr   *addrs;
  char                *gateway;
  char                *broadcast;
  int                  mtu; // 0 = unset
  char                *hwaddress;
  char                *vlan_raw_device;
  int                  vlan_id; // -1 = unset, 1..4094
  struct iface_hook   *pre_up;
  struct iface_hook   *post_up;
  struct iface_hook   *pre_down;
  struct iface_hook   *post_down;
  struct iface_option *options;
  char                *bridge_ports;      // space-separated
  char                *bridge_stp;        // "on"/"off"
  int                  bridge_vlan_aware; // -1 unset, 0 no, 1 yes
  int                  vrf_table;         // -1 unset; else iface is the VRF device
  char                *vrf_master;        // named VRF this iface joins

  // vxlan-* family (ifupdown2); vxlan-id marks a VXLAN device stanza
  int   vxlan_id;          // -1 unset, 0..16777215
  char *vxlan_local_addr;  // IFLA_VXLAN_LOCAL[6]
  char *vxlan_remote_addr; // IFLA_VXLAN_GROUP[6]
  char *vxlan_dev;         // underlay (IFLA_VXLAN_LINK)
  int   vxlan_port;        // 0 unset -> default 4789
  int   vxlan_learning;    // -1 unset, 0 off, 1 on
  int   vxlan_ttl;         // -1 unset, 0..255

  // bond-* family (Debian/Cumulus); any bond-* marks a bonding master
  char                  *bond_mode;    // bond-mode (name or number)
  char                  *bond_slaves;  // space-separated member names
  char                  *bond_primary; // bond-primary (member name)
  int                    bond_miimon;  // -1 unset
  struct iface_bond_opt *bond_opts;    // rest of the bond-* family
  char                  *bond_master;  // legacy slave-side: join this bond

  // `link-type` (ifupdown2 link addon): kind the daemon creates; "dummy"
  char *link_type;

  int                 auto_flag; // IFACE_AUTO|IFACE_HOTPLUG bits
  struct linkd_iface *next;
};

bool iface_is_bridge(const struct linkd_iface *ifc);
bool iface_is_vrf(const struct linkd_iface *ifc);
bool iface_is_bond(const struct linkd_iface *ifc);
bool iface_is_vxlan(const struct linkd_iface *ifc);
bool iface_is_dummy(const struct linkd_iface *ifc);
// device linkd may delete: explicit kind directive only (vlan with a known
// raw device, bridge-*, vrf-table, bond-*, vxlan-id, link-type). A `br*` name
// alone matches iface_is_bridge and is created, but owns nothing
bool iface_owns_device(const struct linkd_iface *ifc);
bool iface_method_is(const struct linkd_iface *ifc, const char *method);

void ifaces_register(void);

struct cnf_directive *cfg_parse_auto(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse);
struct cnf_directive *cfg_parse_iface(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse);

struct linkd_iface *ifaces_list(void);
struct linkd_iface *ifaces_find(const char *name);
void                ifaces_free(void);
struct linkd_iface *ifaces_detach(void);
void                ifaces_free_list(struct linkd_iface *list);
void                ifaces_set_auto(const char *name, int flag);

#endif // __LINKD_CONFIG_IFACES_H__
