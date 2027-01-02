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

// hook list entry (interfaces(5))
struct iface_hook {
  char              *cmd;
  struct iface_hook *next;
};

// IF_<OPTION> env entry (interfaces(5))
struct iface_option {
  char                *name;  // as written
  char                *value; // args joined by single spaces
  struct iface_option *next;
};

// "ff:ff:ff:ff:ff:ff" + NUL: snprintf output of a cleaned hwaddress
#define LINKD_HWADDRTEXT_LEN 18

// auto_flag bits (ifup(8) -a class semantics)
#define IFACE_AUTO    1 // auto|allow-auto class (ifup(8) -a)
#define IFACE_HOTPLUG 2 // allow-hotplug class (ifup(8) -a)

// `rename CUR=NEW` entry (interfaces(5) INTERFACE RENAMING)
struct iface_rename {
  char                *cur;
  char                *newname;
  struct iface_rename *next;
};

struct linkd_iface {
  char                *name;
  char                *method; // static|dhcp|loopback|manual; NULL = static
  char                *family; // inet|inet6|NULL
  struct iface_addr   *addrs;
  char                *gateway;
  char                *broadcast;
  char                *pointopoint; // inet peer (IFA_ADDRESS pairing)
  int                  scope;       // -1 unset; RT_SCOPE_* (rtnl_scope_val)
  int                  metric;      // -1 unset; default-route RTA_PRIORITY
  int                  mtu;         // 0 = unset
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

  // vxlan-* (ifupdown2 addons/vxlan.py _modinfo); exact names, no aliases
  int   vxlan_id;          // -1 unset; validrange 1..16777214 (vxlan.py)
  char *vxlan_local;       // vxlan-local-tunnelip (IFLA_VXLAN_LOCAL[6])
  char *vxlan_group;       // svcnodeip/mcastgrp[6] (IFLA_VXLAN_GROUP[6]); family by name
  int   vxlan_group_mcast; // -1 unset, 0 svcnodeip*, 1 mcastgrp*; mixup fatal (vxlan.py)
  char *vxlan_physdev;     // vxlan-physdev (IFLA_VXLAN_LINK)
  int   vxlan_port;        // 0 unset -> default 4789 (vxlan.py)
  int   vxlan_learning;    // -1 unset, 0 off, 1 on
  int   vxlan_ttl;         // -1 unset, 0..255; "auto" -> 0 (vxlan.py)
  int   vxlan_tos;         // -1 unset, 0..255; "inherit" -> 1 (vxlan.py)
  int   vxlan_ageing;      // 0 unset (upstream falsy skip), 0..4096
  int   vxlan_udp_csum;    // -1 unset (IFLA_VXLAN_UDP_CSUM)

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
struct cnf_directive *cfg_parse_mapping(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse);
struct cnf_directive *cfg_parse_no_auto_down(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse);
struct cnf_directive *cfg_parse_no_scripts(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse);
struct cnf_directive *cfg_parse_rename(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse);
struct cnf_directive *cfg_parse_iface(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse);

struct linkd_iface        *ifaces_list(void);
struct linkd_iface        *ifaces_find(const char *name);
const struct iface_rename *ifaces_renames(void);
int                        ifaces_no_auto_down(const char *name);
void                       ifaces_free(void);
struct linkd_iface        *ifaces_detach(void);
void                       ifaces_free_list(struct linkd_iface *list);
void                       ifaces_set_auto(const char *name, int flag);

#endif // __LINKD_CONFIG_IFACES_H__
