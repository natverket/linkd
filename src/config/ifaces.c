#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "finwo/cnfparse.h"

#include "netlink/rtnl.h"
#include "util/config.h"

#include "ifaces.h"

static struct linkd_iface  *ifaces       = NULL;
static struct linkd_iface  *ifaces_tail  = NULL;
static struct iface_rename *renames      = NULL;
static struct iface_rename *renames_tail = NULL;

struct name_entry {
  char              *name;
  struct name_entry *next;
};

static struct name_entry *no_auto_down      = NULL;
static struct name_entry *no_auto_down_tail = NULL;

static void hooks_free(struct iface_hook *head) {
  for (struct iface_hook *hook = head, *next; hook; hook = next) {
    next = hook->next;
    free(hook->cmd);
    free(hook);
  }
}

// -1 sentinel where 0 is a valid value; set every sentinel here only
static struct linkd_iface *iface_new(const char *name) {
  struct linkd_iface *ifc = calloc(1, sizeof(*ifc));
  if (!ifc) return NULL;
  ifc->name              = name ? strdup(name) : NULL;
  ifc->vlan_id           = -1;
  ifc->bridge_vlan_aware = -1;
  ifc->vrf_table         = -1;
  ifc->vxlan_id          = -1;
  ifc->vxlan_learning    = -1;
  ifc->vxlan_ttl         = -1;
  ifc->vxlan_tos         = -1;
  ifc->vxlan_ageing      = 0;
  ifc->vxlan_udp_csum    = -1;
  ifc->vxlan_group_mcast = -1;
  ifc->bond_miimon       = -1;
  ifc->scope             = -1;
  ifc->metric            = -1;
  return ifc;
}

// any bond-* master option marks a bonding master stanza
bool iface_is_bond(const struct linkd_iface *ifc) {
  if (!ifc) return false;
  if (ifc->bond_mode || ifc->bond_slaves || ifc->bond_primary) return true;
  if (ifc->bond_miimon >= 0 || ifc->bond_opts) return true;
  return false;
}

// `vxlan-id` marks a VXLAN device; the kernel requires the VNI
bool iface_is_vxlan(const struct linkd_iface *ifc) {
  return ifc && ifc->vxlan_id >= 0;
}

// `br` prefix: fallback only; explicit bridge-* wins; vlan/vrf/vxlan/bond/dummy excluded
bool iface_is_bridge(const struct linkd_iface *ifc) {
  if (!ifc) return false;
  if (ifc->bridge_ports) return true;
  if (ifc->bridge_stp) return true;
  if (ifc->bridge_vlan_aware >= 0) return true;
  if (ifc->vlan_id >= 0) return false;
  if (ifc->vrf_table >= 0) return false;
  if (ifc->vxlan_id >= 0) return false;
  if (iface_is_bond(ifc)) return false;
  if (iface_is_dummy(ifc)) return false;
  return !strncmp(ifc->name, "br", 2);
}

// `vrf-table` marks a VRF; `vrf <name>` marks a member of one.
bool iface_is_vrf(const struct linkd_iface *ifc) {
  return ifc && ifc->vrf_table >= 0;
}

// `link-type dummy` marks a dummy device stanza (ifupdown2 link addon)
bool iface_is_dummy(const struct linkd_iface *ifc) {
  return ifc && ifc->link_type && !strcasecmp(ifc->link_type, "dummy");
}

// device linkd may delete: an explicit kind directive. The `br` name fallback
// in iface_is_bridge configures and creates, but grants no deletion
bool iface_owns_device(const struct linkd_iface *ifc) {
  if (!ifc) return false;
  if (ifc->vlan_id >= 0) return ifc->vlan_raw_device || strchr(ifc->name, '.') != NULL;
  if (ifc->bridge_ports || ifc->bridge_stp) return true;
  if (ifc->bridge_vlan_aware >= 0) return true;
  return iface_is_vrf(ifc) || iface_is_bond(ifc) || iface_is_vxlan(ifc) || iface_is_dummy(ifc);
}

// NULL method means static
bool iface_method_is(const struct linkd_iface *ifc, const char *method) {
  if (!ifc) return false;
  if (!ifc->method) return !strcasecmp(method, "static");
  return !strcasecmp(ifc->method, method);
}

// auto ids from 1001 (Cumulus parity); skips reserved 253-255 + claimed ids
#define VRF_TABLE_AUTO_BASE 1001
static int vrf_table_auto(const char *name) {
  struct linkd_iface *cur;
  int                 candidate;
  for (candidate = VRF_TABLE_AUTO_BASE; candidate < 2147483647; candidate++) {
    int taken = 0;
    for (cur = ifaces; cur; cur = cur->next) {
      // re-parsing own stanza keeps existing table
      if (name && cur->name && !strcmp(cur->name, name)) continue;
      if (cur->vrf_table == candidate) {
        taken = 1;
        break;
      }
    }
    if (!taken) return candidate;
  }
  return -1;
}

struct linkd_iface *ifaces_list(void) {
  return ifaces;
}

struct linkd_iface *ifaces_find(const char *name) {
  struct linkd_iface *cur;
  for (cur = ifaces; cur; cur = cur->next) {
    if (!strcmp(cur->name, name)) return cur;
  }
  return NULL;
}

const struct iface_rename *ifaces_renames(void) {
  return renames;
}

int ifaces_no_auto_down(const char *name) {
  for (const struct name_entry *entry = no_auto_down; entry; entry = entry->next)
    if (!strcmp(entry->name, name)) return 1;
  return 0;
}

void ifaces_set_auto(const char *name, int flag) {
  struct linkd_iface *cur = ifaces_find(name);
  if (cur) {
    cur->auto_flag |= flag;
    return;
  }
  // placeholder: `auto` may precede `iface`
  cur            = iface_new(name);
  cur->auto_flag = flag;
  if (ifaces_tail) {
    ifaces_tail->next = cur;
  } else {
    ifaces = cur;
  }
  ifaces_tail = cur;
}

void ifaces_free_list(struct linkd_iface *list) {
  struct linkd_iface *cur = list;
  struct linkd_iface *next;
  while (cur) {
    next = cur->next;
    free(cur->name);
    free(cur->method);
    free(cur->family);
    free(cur->gateway);
    free(cur->broadcast);
    free(cur->hwaddress);
    free(cur->vlan_raw_device);
    hooks_free(cur->pre_up);
    hooks_free(cur->post_up);
    hooks_free(cur->pre_down);
    hooks_free(cur->post_down);
    for (struct iface_option *opt = cur->options, *opt_next; opt; opt = opt_next) {
      opt_next = opt->next;
      free(opt->name);
      free(opt->value);
      free(opt);
    }
    free(cur->bridge_ports);
    free(cur->bridge_stp);
    free(cur->pointopoint);
    free(cur->vrf_master);
    free(cur->vxlan_local);
    free(cur->vxlan_group);
    free(cur->vxlan_physdev);
    free(cur->bond_mode);
    free(cur->bond_slaves);
    free(cur->bond_primary);
    free(cur->bond_master);
    free(cur->link_type);
    for (struct iface_bond_opt *entry = cur->bond_opts, *entry_next; entry; entry = entry_next) {
      entry_next = entry->next;
      free(entry->name);
      free(entry->value);
      free(entry);
    }
    for (struct iface_addr *addr = cur->addrs, *addr_next; addr; addr = addr_next) {
      addr_next = addr->next;
      free(addr->address);
      free(addr->netmask);
      free(addr);
    }
    free(cur);
    cur = next;
  }
}

// detach the model: caller owns the list until ifaces_free_list
struct linkd_iface *ifaces_detach(void) {
  struct linkd_iface *list = ifaces;
  ifaces                   = NULL;
  ifaces_tail              = NULL;
  for (struct iface_rename *entry = renames, *next; entry; entry = next) {
    next = entry->next;
    free(entry->cur);
    free(entry->newname);
    free(entry);
  }
  renames      = NULL;
  renames_tail = NULL;
  for (struct name_entry *entry = no_auto_down, *next; entry; entry = next) {
    next = entry->next;
    free(entry->name);
    free(entry);
  }
  no_auto_down      = NULL;
  no_auto_down_tail = NULL;
  return list;
}

void ifaces_free(void) {
  ifaces_free_list(ifaces_detach());
}

// cleanup_hwaddress: "random" = locally-administered unicast; <class> prefix dropped (archcommon.c:82-113)
static int hw_random_mac(char *out) {
  unsigned char mac[ETH_ALEN];
  int           fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) return -1;
  if (read(fd, mac, sizeof(mac)) != (ssize_t)sizeof(mac)) {
    close(fd);
    return -1;
  }
  close(fd);
  mac[0] |= 0x2;
  mac[0] &= (unsigned char)~0x1;
  snprintf(out, LINKD_HWADDRTEXT_LEN, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return 0;
}

static void hwaddress_strip_class(char *value) {
  char *space = strchr(value, ' ');
  if (!space) return;
  *space = '\0';
  if (!strcasecmp(value, "ether") || !strcasecmp(value, "ax25") || !strcasecmp(value, "ARCnet") ||
      !strcasecmp(value, "netrom"))
    memmove(value, space + 1, strlen(space + 1) + 1);
}

static void iface_add_addr(struct linkd_iface *iface, const char *addr, const char *netmask) {
  struct iface_addr *a = calloc(1, sizeof(*a));
  a->address           = strdup(addr);
  if (netmask) a->netmask = strdup(netmask);
  a->next = NULL;
  if (!iface->addrs) {
    iface->addrs = a;
  } else {
    struct iface_addr *cur = iface->addrs;
    while (cur->next) cur = cur->next;
    cur->next = a;
  }
}

// digits-only integer in [min,max]; -1 on bad text or out of range
static int num_value(const char *text, long min, long max, long *out) {
  char *end = NULL;
  long  num = strtol(text, &end, 10);
  if (!end || *end || num < min || num > max) return -1;
  *out = num;
  return 0;
}

// vxlan.py value domains: family pinned per attribute name
static int vxlan_ip_ok(const char *text, int family) {
  unsigned char raw[16];
  return inet_pton(family, text, raw) == 1;
}

// one IFLA_VXLAN_GROUP[6]; svcnodeip/mcastgrp mixup fatal
// (vxlan.py __config_vxlan_group)
static int vxlan_group_set(struct linkd_iface *iface, const char *value, const char *name, int is_mcast) {
  if (iface->vxlan_group_mcast >= 0 && iface->vxlan_group_mcast != is_mcast) {
    cfg_error("`%s`: vxlan-svcnodeip and vxlan-mcastgrp are mutually exclusive (vxlan.py)", name);
    return -1;
  }
  free(iface->vxlan_group);
  iface->vxlan_group       = strdup(value);
  iface->vxlan_group_mcast = is_mcast;
  return 0;
}

static int vxlan_bool(const char *name, const char *value, int *out) {
  if (!strcasecmp(value, "yes") || !strcasecmp(value, "on") || !strcmp(value, "1")) {
    *out = 1;
    return 0;
  }
  if (!strcasecmp(value, "no") || !strcasecmp(value, "off") || !strcmp(value, "0")) {
    *out = 0;
    return 0;
  }
  cfg_error("`%s` expects yes/no/on/off", name);
  return -1;
}

// vxlan-* name set and domains (ifupdown2 addons/vxlan.py _modinfo);
// no aliases; fdb/vni-subsystem names rejected
static int cfg_opt_vxlan(struct linkd_iface *iface, const struct cnf_directive *sub) {
  const char *name  = sub->name;
  const char *value = sub->argc == 1 ? sub->argv[0] : NULL;
  long        num;

  if (!strcasecmp(name, "vxlan-local-addr") || !strcasecmp(name, "vxlan-remote-addr") ||
      !strcasecmp(name, "vxlan-dev")) {
    cfg_error(
      "`%s`: pre-upstream spelling removed; upstream names: "
      "vxlan-local-tunnelip, vxlan-svcnodeip, vxlan-physdev",
      name
    );
    return -1;
  }
  if (!strcasecmp(name, "vxlan-remoteip") || !strcasecmp(name, "vxlan-mcastgrp-map") ||
      !strcasecmp(name, "vxlan-remoteip-map") || !strcasecmp(name, "vxlan-vnifilter") ||
      !strcasecmp(name, "vxlan-purge-remotes") || !strcasecmp(name, "vxlan-vni")) {
    cfg_error("`%s`: unsupported in linkd (bridge fdb/vni subsystem, vxlan.py SVD/FDB path)", name);
    return -1;
  }
  if (!strcasecmp(name, "vxlan-id")) {
    if (!value || num_value(value, 1, 16777214, &num) != 0) {
      cfg_error("`vxlan-id` expects a VNI 1-16777214");
      return -1;
    }
    iface->vxlan_id = (int)num;
    return 0;
  }
  if (!strcasecmp(name, "vxlan-local-tunnelip")) {
    if (!value) {
      cfg_error("`vxlan-local-tunnelip` expects 1 arg");
      return -1;
    }
    // AF_INET only (vxlan.py registration)
    if (!vxlan_ip_ok(value, AF_INET)) {
      cfg_error("`vxlan-local-tunnelip`: invalid IPv4 `%s`", value);
      return -1;
    }
    free(iface->vxlan_local);
    iface->vxlan_local = strdup(value);
    return 0;
  }
  if (!strcasecmp(name, "vxlan-svcnodeip") || !strcasecmp(name, "vxlan-mcastgrp")) {
    if (!value) {
      cfg_error("`%s` expects 1 arg", name);
      return -1;
    }
    if (!vxlan_ip_ok(value, AF_INET)) {
      cfg_error("`%s`: invalid IPv4 `%s`", name, value);
      return -1;
    }
    return vxlan_group_set(iface, value, name, !strcasecmp(name, "vxlan-mcastgrp"));
  }
  if (!strcasecmp(name, "vxlan-svcnodeip6") || !strcasecmp(name, "vxlan-mcastgrp6")) {
    if (!value) {
      cfg_error("`%s` expects 1 arg", name);
      return -1;
    }
    if (!vxlan_ip_ok(value, AF_INET6)) {
      cfg_error("`%s`: invalid IPv6 `%s`", name, value);
      return -1;
    }
    return vxlan_group_set(iface, value, name, !strcasecmp(name, "vxlan-mcastgrp6"));
  }
  if (!strcasecmp(name, "vxlan-physdev")) {
    if (!value) {
      cfg_error("`vxlan-physdev` expects 1 arg");
      return -1;
    }
    free(iface->vxlan_physdev);
    iface->vxlan_physdev = strdup(value);
    return 0;
  }
  if (!strcasecmp(name, "vxlan-port")) {
    if (!value || num_value(value, 1, 65535, &num) != 0) {
      cfg_error("`vxlan-port` expects a UDP port 1-65535");
      return -1;
    }
    iface->vxlan_port = (int)num;
    return 0;
  }
  if (!strcasecmp(name, "vxlan-learning") || !strcasecmp(name, "vxlan-udp-csum")) {
    int on;
    if (!value || vxlan_bool(name, value, &on) != 0) return -1;
    if (!strcasecmp(name, "vxlan-learning"))
      iface->vxlan_learning = on;
    else
      iface->vxlan_udp_csum = on;
    return 0;
  }
  if (!strcasecmp(name, "vxlan-ttl")) {
    if (!value) {
      cfg_error("`vxlan-ttl` expects 1 arg");
      return -1;
    }
    if (!strcasecmp(value, "auto")) {
      iface->vxlan_ttl = 0; // vxlan.py get_vxlan_ttl_from_string: auto=0
      return 0;
    }
    if (num_value(value, 0, 255, &num) != 0) {
      cfg_error("`vxlan-ttl` expects 0-255 or auto");
      return -1;
    }
    iface->vxlan_ttl = (int)num;
    return 0;
  }
  if (!strcasecmp(name, "vxlan-tos")) {
    if (!value) {
      cfg_error("`vxlan-tos` expects 1 arg");
      return -1;
    }
    if (!strcasecmp(value, "inherit")) {
      iface->vxlan_tos = 1; // vxlan.py get_vxlan_tos_from_string: inherit=1
      return 0;
    }
    if (num_value(value, 0, 255, &num) != 0) {
      cfg_error("`vxlan-tos` expects 0-255 or inherit");
      return -1;
    }
    iface->vxlan_tos = (int)num;
    return 0;
  }
  if (!strcasecmp(name, "vxlan-ageing")) {
    if (!value || num_value(value, 0, 4096, &num) != 0) {
      cfg_error("`vxlan-ageing` expects 0-4096");
      return -1;
    }
    iface->vxlan_ageing = (int)num;
    return 0;
  }
  cfg_error("unknown vxlan option `%s`", name);
  return -1;
}

// directive args joined with single spaces
static char *join_args(const struct cnf_directive *sub) {
  size_t len = 0;
  for (int i = 0; i < (int)sub->argc; i++) len += strlen(sub->argv[i]) + 1;
  char *cmd = calloc(1, len + 1);
  if (!cmd) return NULL;
  for (int i = 0; i < (int)sub->argc; i++) {
    strcat(cmd, sub->argv[i]);
    if (i + 1 < (int)sub->argc) strcat(cmd, " ");
  }
  return cmd;
}

// repeats accumulate, file order (interfaces(5)); takes ownership of cmd
static int iface_add_hook(struct iface_hook **list, char *cmd) {
  struct iface_hook *hook = calloc(1, sizeof(*hook));
  if (!hook) {
    free(cmd);
    return -1;
  }
  hook->cmd = cmd;
  while (*list) list = &(*list)->next;
  *list = hook;
  return 0;
}

// IF_<OPTION> bag; last value per name wins
static void iface_add_option(struct linkd_iface *iface, const char *name, char *value) {
  struct iface_option *opt;

  for (opt = iface->options; opt; opt = opt->next) {
    if (!strcasecmp(opt->name, name)) {
      free(opt->value);
      opt->value = value;
      return;
    }
  }
  opt = calloc(1, sizeof(*opt));
  if (!opt) {
    free(value);
    return;
  }
  opt->name  = strdup(name);
  opt->value = value;
  if (!opt->name) {
    free(opt->value);
    free(opt);
    return;
  }
  struct iface_option **tail = &iface->options;
  while (*tail) tail = &(*tail)->next;
  *tail = opt;
}

// bond option name/value against the IFLA_BOND_* table in rtnl.c
static int bond_opt_check(const char *opt, const char *value, const char *directive) {
  int rc = rtnl_bond_opt_check(opt, value);
  if (rc == -1) cfg_error("`%s`: unknown bonding option", directive);
  if (rc == -2) cfg_error("`%s`: invalid value `%s`", directive, value);
  return rc == 0 ? 0 : -1;
}

// bond option name equality: '-' and '_' interchangeable, as bond_name_eq
static int bond_opt_name_eq(const char *name, const char *stored) {
  for (; *name && *stored; name++, stored++) {
    char ca = (*name == '-') ? '_' : *name;
    char cb = (*stored == '-') ? '_' : *stored;
    if (ca != cb) return 0;
  }
  return *name == *stored;
}

static void iface_add_bond_opt(struct linkd_iface *iface, const char *name, const char *value) {
  struct iface_bond_opt *entry;

  // repeated option: last value wins (ifupdown stanza semantics)
  for (entry = iface->bond_opts; entry; entry = entry->next) {
    if (bond_opt_name_eq(entry->name, name)) {
      char *dup = strdup(value);
      if (!dup) return;
      free(entry->value);
      entry->value = dup;
      return;
    }
  }
  entry = calloc(1, sizeof(*entry));
  if (!entry) return;
  entry->name  = strdup(name);
  entry->value = strdup(value);
  if (!entry->name || !entry->value) {
    free(entry->name);
    free(entry->value);
    free(entry);
    return;
  }
  struct iface_bond_opt **tail = &iface->bond_opts;
  while (*tail) tail = &(*tail)->next;
  *tail = entry;
}

static void iface_inherit_str(char **dst, const char *src) {
  if (!src) return;
  free(*dst);
  *dst = strdup(src);
}

static void iface_inherit_addrs(struct iface_addr **dst, const struct iface_addr *src) {
  struct iface_addr *head = NULL, **tail = &head;
  for (const struct iface_addr *a = src; a; a = a->next) {
    struct iface_addr *copy = calloc(1, sizeof(*copy));
    copy->address           = strdup(a->address);
    copy->netmask           = a->netmask ? strdup(a->netmask) : NULL;
    *tail                   = copy;
    tail                    = &copy->next;
  }
  if (!head) return;
  *tail = *dst;
  *dst  = head;
}

static void iface_inherit_hooks(struct iface_hook **dst, const struct iface_hook *src) {
  struct iface_hook *head = NULL, **tail = &head;
  for (const struct iface_hook *h = src; h; h = h->next) {
    struct iface_hook *copy = calloc(1, sizeof(*copy));
    copy->next              = NULL;
    copy->cmd               = strdup(h->cmd);
    *tail                   = copy;
    tail                    = &copy->next;
  }
  if (!head) return;
  *tail = *dst;
  *dst  = head;
}

static void iface_inherit_options(struct iface_option **dst, const struct iface_option *src) {
  struct iface_option *head = NULL, **tail = &head;
  for (const struct iface_option *o = src; o; o = o->next) {
    struct iface_option *copy = calloc(1, sizeof(*copy));
    copy->name                = strdup(o->name);
    copy->value               = strdup(o->value);
    *tail                     = copy;
    tail                      = &copy->next;
  }
  if (!head) return;
  *tail = *dst;
  *dst  = head;
}

static void iface_inherit_bond_opts(struct iface_bond_opt **dst, const struct iface_bond_opt *src) {
  struct iface_bond_opt *head = NULL, **tail = &head;
  for (const struct iface_bond_opt *o = src; o; o = o->next) {
    struct iface_bond_opt *copy = calloc(1, sizeof(*copy));
    copy->name                  = strdup(o->name);
    copy->value                 = strdup(o->value);
    *tail                       = copy;
    tail                        = &copy->next;
  }
  if (!head) return;
  *tail = *dst;
  *dst  = head;
}

/* parent first; get_var takes first entry (config.c copy_variables, execute.c get_var) */
static void iface_inherit_apply(struct linkd_iface *child, const struct linkd_iface *parent) {
  iface_inherit_addrs(&child->addrs, parent->addrs);
  iface_inherit_hooks(&child->pre_up, parent->pre_up);
  iface_inherit_hooks(&child->post_up, parent->post_up);
  iface_inherit_hooks(&child->pre_down, parent->pre_down);
  iface_inherit_hooks(&child->post_down, parent->post_down);
  iface_inherit_options(&child->options, parent->options);
  iface_inherit_bond_opts(&child->bond_opts, parent->bond_opts);

  iface_inherit_str(&child->gateway, parent->gateway);
  iface_inherit_str(&child->broadcast, parent->broadcast);
  iface_inherit_str(&child->pointopoint, parent->pointopoint);
  iface_inherit_str(&child->hwaddress, parent->hwaddress);
  iface_inherit_str(&child->vlan_raw_device, parent->vlan_raw_device);
  iface_inherit_str(&child->bridge_ports, parent->bridge_ports);
  iface_inherit_str(&child->bridge_stp, parent->bridge_stp);
  iface_inherit_str(&child->vrf_master, parent->vrf_master);
  iface_inherit_str(&child->bond_mode, parent->bond_mode);
  iface_inherit_str(&child->bond_slaves, parent->bond_slaves);
  iface_inherit_str(&child->bond_primary, parent->bond_primary);
  iface_inherit_str(&child->bond_master, parent->bond_master);
  iface_inherit_str(&child->link_type, parent->link_type);
  iface_inherit_str(&child->vxlan_local, parent->vxlan_local);
  iface_inherit_str(&child->vxlan_group, parent->vxlan_group);
  iface_inherit_str(&child->vxlan_physdev, parent->vxlan_physdev);

  if (parent->mtu) child->mtu = parent->mtu;
  if (parent->scope >= 0) child->scope = parent->scope;
  if (parent->metric >= 0) child->metric = parent->metric;
  if (parent->vlan_id >= 0) child->vlan_id = parent->vlan_id;
  if (parent->bridge_vlan_aware >= 0) child->bridge_vlan_aware = parent->bridge_vlan_aware;
  if (parent->vrf_table >= 0) child->vrf_table = parent->vrf_table;
  if (parent->bond_miimon >= 0) child->bond_miimon = parent->bond_miimon;
  if (parent->vxlan_id >= 0) child->vxlan_id = parent->vxlan_id;
  if (parent->vxlan_group_mcast >= 0) child->vxlan_group_mcast = parent->vxlan_group_mcast;
  if (parent->vxlan_port) child->vxlan_port = parent->vxlan_port;
  if (parent->vxlan_learning >= 0) child->vxlan_learning = parent->vxlan_learning;
  if (parent->vxlan_ttl >= 0) child->vxlan_ttl = parent->vxlan_ttl;
  if (parent->vxlan_tos >= 0) child->vxlan_tos = parent->vxlan_tos;
  if (parent->vxlan_ageing) child->vxlan_ageing = parent->vxlan_ageing;
  if (parent->vxlan_udp_csum >= 0) child->vxlan_udp_csum = parent->vxlan_udp_csum;

  if (!child->family && parent->family) child->family = strdup(parent->family);
  if (!child->method && parent->method) child->method = strdup(parent->method);
}

// auto <if>...; allow-hotplug sets IFACE_HOTPLUG (ifup(8) classes)
struct cnf_directive *cfg_parse_auto(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse) {
  (void)fd;
  (void)udata_reg;
  (void)udata_parse;
  int bits = !strcasecmp(dir->name, "allow-hotplug") ? IFACE_HOTPLUG : IFACE_AUTO;
  int i;
  for (i = 0; i < (int)dir->argc; i++) {
    ifaces_set_auto(dir->argv[i], bits);
  }
  return NULL; // dir: registry-owned
}

// `no-auto-down <if>...` (interfaces(5); ifdown -a skip, ifupdown 0.8.41
// main.c no_auto_down_int)
struct cnf_directive *cfg_parse_no_auto_down(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse) {
  (void)fd;
  (void)udata_reg;
  (void)udata_parse;
  for (int i = 0; i < (int)dir->argc; i++) {
    struct name_entry *entry = calloc(1, sizeof(*entry));
    entry->name              = strdup(dir->argv[i]);
    if (no_auto_down_tail) {
      no_auto_down_tail->next = entry;
    } else {
      no_auto_down = entry;
    }
    no_auto_down_tail = entry;
  }
  return NULL; // dir: registry-owned
}

// `no-scripts <if>...`: gates /etc/network/if-*.d run-parts only
// (ifupdown 0.8.41 execute.c:176); linkd runs no such scripts
struct cnf_directive *cfg_parse_no_scripts(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse) {
  (void)fd;
  (void)dir;
  (void)udata_reg;
  (void)udata_parse;
  return NULL; // dir: registry-owned
}

// `mapping` stanzas: shell map scripts; rejected loudly, no linkd equivalent
// (interfaces(5) MAPPINGS; upstream config.c MAPPING state)
struct cnf_directive *cfg_parse_mapping(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse) {
  (void)fd;
  (void)dir;
  (void)udata_reg;
  (void)udata_parse;
  cfg_error("`mapping` stanzas are not supported in linkd (shell map scripts)");
  return NULL; // dir: registry-owned
}

// `rename CUR=NEW ...` (interfaces(5) INTERFACE RENAMING; ifupdown 0.8.41
// main.c do_rename: applied when ifup is called)
struct cnf_directive *cfg_parse_rename(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse) {
  (void)fd;
  (void)udata_reg;
  (void)udata_parse;
  for (int i = 0; i < (int)dir->argc; i++) {
    const char *eq = strchr(dir->argv[i], '=');
    if (!eq || eq == dir->argv[i] || eq[1] == '\0') {
      cfg_error("`rename` argument needs CUR=NEW, got `%s`", dir->argv[i]);
      return NULL; // dir: registry-owned
    }
    struct iface_rename *entry = calloc(1, sizeof(*entry));
    entry->cur                 = strndup(dir->argv[i], (size_t)(eq - dir->argv[i]));
    entry->newname             = strdup(eq + 1);
    if (renames_tail) {
      renames_tail->next = entry;
    } else {
      renames = entry;
    }
    renames_tail = entry;
  }
  return NULL; // dir: registry-owned
}

// iface <name> [inet|inet6 [method]] [inherits <template>] (ifupdown 0.8.41 config.c)
struct cnf_directive *cfg_parse_iface(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse) {
  struct linkd_iface       *iface;
  struct cnf_directive     *sub    = NULL;
  const struct linkd_iface *parent = NULL;
  (void)udata_reg;
  (void)udata_parse;

  if (dir->argc < 1) {
    cfg_error("`iface` directive: expected `iface <name>` or `iface <name> inet <method>`");
    goto fail;
  }

  const char *name    = dir->argv[0];
  const char *family  = NULL;
  const char *method  = NULL;
  const char *inherit = NULL;
  size_t      pos     = 1;

  if (pos < dir->argc && (!strcasecmp(dir->argv[pos], "inet") || !strcasecmp(dir->argv[pos], "inet6"))) {
    family = dir->argv[pos];
    pos++;
  }
  if (family && pos < dir->argc && strcasecmp(dir->argv[pos], "inherits")) {
    method = dir->argv[pos];
    pos++;
  }
  if (pos < dir->argc) {
    if (strcasecmp(dir->argv[pos], "inherits")) {
      cfg_error("`iface %s`: extra parameter on the iface line: %s", name, dir->argv[pos]);
      goto fail;
    }
    if (pos + 1 >= dir->argc) {
      cfg_error("`iface %s`: inherits keyword is missing a parameter", name);
      goto fail;
    }
    inherit = dir->argv[pos + 1];
    pos += 2;
    if (pos != dir->argc) {
      cfg_error("`iface %s`: extra parameter on the iface line: %s", name, dir->argv[pos]);
      goto fail;
    }
  }
  if (family && !method && !inherit) {
    cfg_error("`iface %s`: no method and no inherits keyword specified", name);
    goto fail;
  }
  if (dir->argc == 1) { // bare form: static, no family
    method = "static";
  }

  if (inherit) {
    parent = ifaces_find(inherit);
    if (!parent || !parent->method) {
      cfg_error("`iface %s`: unknown iface to inherit from: %s", name, inherit);
      goto fail;
    }
  }

  // reuse `auto` placeholder; full stanzas get separate nodes
  iface               = ifaces_find(name);
  int was_placeholder = 0;
  if (iface && !iface->method && !iface->family && !iface->addrs) {
    was_placeholder = 1;
  } else if (iface) {
    was_placeholder = 0;
  }

  if (iface && was_placeholder) {
    free(iface->method);
    free(iface->family);
    iface->method = method ? strdup(method) : NULL;
    iface->family = family ? strdup(family) : NULL;
  } else {
    iface         = iface_new(name);
    iface->method = method ? strdup(method) : NULL;
    iface->family = family ? strdup(family) : NULL;
    if (ifaces_tail) {
      ifaces_tail->next = iface;
    } else {
      ifaces = iface;
    }
    ifaces_tail = iface;
  }

  // dot notation: swp1.100 -> raw swp1, vlan 100
  char *dot = strrchr(iface->name, '.');
  if (dot && !iface->vlan_raw_device) {
    char *end = NULL;
    long  vid = strtol(dot + 1, &end, 10);
    if (end != dot + 1 && *end == '\0' && vid >= 1 && vid <= 4094) {
      iface->vlan_id = (int)vid;
      // explicit vlan-raw-device wins
    }
  }

  for (;;) {
    sub = cnf_directive_read(fd);
    if (!sub) { // NULL: EOF (cnf_errno 0) or error; end stanza
      if (parent) iface_inherit_apply(iface, parent);
      return NULL;
    }

    // stanza boundary: top-level keywords end it (interfaces(5) FILE FORMAT)
    if (!strcasecmp(sub->name, "auto") || !strcasecmp(sub->name, "allow-auto") ||
        !strcasecmp(sub->name, "allow-hotplug") || !strcasecmp(sub->name, "iface") ||
        !strcasecmp(sub->name, "mapping") || !strcasecmp(sub->name, "source") ||
        !strcasecmp(sub->name, "source-directory") || !strcasecmp(sub->name, "rename") ||
        !strcasecmp(sub->name, "no-auto-down") || !strcasecmp(sub->name, "no-scripts")) {
      if (parent) iface_inherit_apply(iface, parent);
      return sub; // registry re-dispatch; no free
    }

    // record every stanza option for the env (interfaces(5))
    iface_add_option(iface, sub->name, sub->argc ? join_args(sub) : strdup(""));

    if (0) {
    } else if (!strcasecmp("address", sub->name)) {
      if (sub->argc < 1 || sub->argc > 2) {
        cfg_error("`address` expects 1 or 2 args (address + optional netmask)");
        goto fail;
      }
      const char *addr = sub->argv[0];
      const char *nm   = sub->argc > 1 ? sub->argv[1] : NULL;
      iface_add_addr(iface, addr, nm);
    } else if (!strcasecmp("netmask", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`netmask` expects 1 arg");
        goto fail;
      }
      // netmask attaches to last netmask-less address
      struct iface_addr *a = iface->addrs;
      if (!a) {
        cfg_error("`netmask` without preceding `address`");
        goto fail;
      }
      while (a->next) a = a->next;
      free(a->netmask);
      a->netmask = strdup(sub->argv[0]);
    } else if (!strcasecmp("broadcast", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`broadcast` expects 1 arg");
        goto fail;
      }
      free(iface->broadcast);
      iface->broadcast = strdup(sub->argv[0]);
    } else if (!strcasecmp("pointopoint", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`pointopoint` expects 1 arg");
        goto fail;
      }
      free(iface->pointopoint);
      iface->pointopoint = strdup(sub->argv[0]);
    } else if (!strcasecmp("scope", sub->name)) {
      if (sub->argc != 1 || rtnl_scope_val(sub->argv[0], &iface->scope) != 0) {
        cfg_error("`scope` expects an address scope name or number");
        goto fail;
      }
    } else if (!strcasecmp("metric", sub->name)) {
      long mnum;
      if (sub->argc != 1 || num_value(sub->argv[0], 0, 2147483647L, &mnum) != 0) {
        cfg_error("`metric` expects an integer");
        goto fail;
      }
      iface->metric = (int)mnum;
    } else if (!strcasecmp("gateway", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`gateway` expects 1 arg");
        goto fail;
      }
      free(iface->gateway);
      iface->gateway = strdup(sub->argv[0]);
    } else if (!strcasecmp("mtu", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`mtu` expects 1 arg");
        goto fail;
      }
      iface->mtu = atoi(sub->argv[0]);
    } else if (!strcasecmp("hwaddress", sub->name) || !strcasecmp("hw-address", sub->name)) {
      if (sub->argc < 1) {
        cfg_error("`hwaddress` expects a value");
        goto fail;
      }
      char *value = join_args(sub);
      if (!strcasecmp(value, "random")) {
        char *grown = realloc(value, LINKD_HWADDRTEXT_LEN);
        if (grown) {
          value = grown;
          if (hw_random_mac(value) != 0) snprintf(value, LINKD_HWADDRTEXT_LEN, "random");
        }
      } else {
        hwaddress_strip_class(value);
      }
      free(iface->hwaddress);
      iface->hwaddress = value;
    } else if (!strcasecmp("vlan-raw-device", sub->name) || !strcasecmp("vlan_raw_device", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`vlan-raw-device` expects 1 arg");
        goto fail;
      }
      free(iface->vlan_raw_device);
      iface->vlan_raw_device = strdup(sub->argv[0]);
    } else if (!strcasecmp("vlan-id", sub->name) || !strcasecmp("vlan_id", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`vlan-id` expects 1 arg");
        goto fail;
      }
      iface->vlan_id = atoi(sub->argv[0]);
    } else if (!strcasecmp("pre-up", sub->name) || !strcasecmp("pre_up", sub->name)) {
      if (sub->argc < 1) {
        cfg_error("`pre-up` expects at least 1 arg");
        goto fail;
      }
      char *cmd = join_args(sub);
      if (cmd) iface_add_hook(&iface->pre_up, cmd);
    } else if (!strcasecmp("post-up", sub->name) || !strcasecmp("post_up", sub->name)) {
      if (sub->argc < 1) {
        cfg_error("`post-up` expects at least 1 arg");
        goto fail;
      }
      char *cmd = join_args(sub);
      if (cmd) iface_add_hook(&iface->post_up, cmd);
    } else if (!strcasecmp("pre-down", sub->name) || !strcasecmp("pre_down", sub->name)) {
      if (sub->argc < 1) {
        cfg_error("`pre-down` expects at least 1 arg");
        goto fail;
      }
      char *cmd = join_args(sub);
      if (cmd) iface_add_hook(&iface->pre_down, cmd);
    } else if (!strcasecmp("post-down", sub->name) || !strcasecmp("post_down", sub->name)) {
      if (sub->argc < 1) {
        cfg_error("`post-down` expects at least 1 arg");
        goto fail;
      }
      char *cmd = join_args(sub);
      if (cmd) iface_add_hook(&iface->post_down, cmd);
    } else if (!strcasecmp("up", sub->name)) {
      // alias onto post-up, file order kept (interfaces(5))
      if (sub->argc < 1) {
        cfg_error("`up` expects at least 1 arg");
        goto fail;
      }
      char *cmd = join_args(sub);
      if (cmd) iface_add_hook(&iface->post_up, cmd);
    } else if (!strcasecmp("down", sub->name)) {
      // alias onto pre-down (interfaces(5))
      if (sub->argc < 1) {
        cfg_error("`down` expects at least 1 arg");
        goto fail;
      }
      char *cmd = join_args(sub);
      if (cmd) iface_add_hook(&iface->pre_down, cmd);
    } else if (!strcasecmp("bridge-ports", sub->name) || !strcasecmp("bridge_ports", sub->name)) {
      if (sub->argc < 1) {
        cfg_error("`bridge-ports` expects at least 1 arg");
        goto fail;
      }
      size_t len = 0;
      for (int i = 0; i < (int)sub->argc; i++) len += strlen(sub->argv[i]) + 1;
      char *cmd = calloc(1, len + 1);
      for (int i = 0; i < (int)sub->argc; i++) {
        strcat(cmd, sub->argv[i]);
        if (i + 1 < (int)sub->argc) strcat(cmd, " ");
      }
      free(iface->bridge_ports);
      iface->bridge_ports = cmd;
    } else if (!strcasecmp("bridge-stp", sub->name) || !strcasecmp("bridge_stp", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`bridge-stp` expects 1 arg (on/off)");
        goto fail;
      }
      free(iface->bridge_stp);
      iface->bridge_stp = strdup(sub->argv[0]);
    } else if (!strcasecmp("bridge-vlan-aware", sub->name) || !strcasecmp("bridge_vlan_aware", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`bridge-vlan-aware` expects 1 arg (yes/no)");
        goto fail;
      }
      if (!strcasecmp(sub->argv[0], "yes") || !strcasecmp(sub->argv[0], "on") || !strcasecmp(sub->argv[0], "1"))
        iface->bridge_vlan_aware = 1;
      else if (!strcasecmp(sub->argv[0], "no") || !strcasecmp(sub->argv[0], "off") || !strcasecmp(sub->argv[0], "0"))
        iface->bridge_vlan_aware = 0;
      else {
        cfg_error("`bridge-vlan-aware` expects yes/no");
        goto fail;
      }
    }
    // `vrf <name>`: enslave to existing VRF
    else if (!strcasecmp("vrf", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`vrf` expects 1 arg (vrf device name)");
        goto fail;
      }
      free(iface->vrf_master);
      iface->vrf_master = strdup(sub->argv[0]);
    }
    // `vrf-table <id|auto>`: this interface is the VRF device
    else if (!strcasecmp("vrf-table", sub->name) || !strcasecmp("vrf_table", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`vrf-table` expects 1 arg (table id or `auto`)");
        goto fail;
      }
      if (!strcasecmp(sub->argv[0], "auto")) {
        iface->vrf_table = vrf_table_auto(iface->name);
        if (iface->vrf_table < 0) {
          cfg_error("`vrf-table auto`: no free table id");
          goto fail;
        }
      } else {
        char *end = NULL;
        long  num = strtol(sub->argv[0], &end, 10);
        if (!end || *end || num <= 0 || num > 2147483647L) {
          cfg_error("`vrf-table` expects a positive table id or `auto`, got `%s`", sub->argv[0]);
          goto fail;
        }
        if (num == 253 || num == 254 || num == 255) {
          cfg_error("`vrf-table` %ld is a reserved table (default/main/local)", num);
          goto fail;
        }
        iface->vrf_table = (int)num;
      }
    }
    // `link-type` (ifupdown2 link addon); `dummy` only, other kinds excluded
    else if (!strcasecmp("link-type", sub->name) || !strcasecmp("link_type", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`link-type` expects 1 arg");
        goto fail;
      }
      if (strcasecmp(sub->argv[0], "dummy") != 0) {
        cfg_error("`link-type` expects `dummy`, got `%s`", sub->argv[0]);
        goto fail;
      }
      free(iface->link_type);
      iface->link_type = strdup(sub->argv[0]);
    }
    // `vxlan-*` family (ifupdown2 vxlan.py); unknown vxlan-prefixed names fatal
    else if (!strncasecmp(sub->name, "vxlan", 5)) {
      if (cfg_opt_vxlan(iface, sub) != 0) goto fail;
    }
    // `bond-*` family (Debian/Cumulus bonding support): a bonding master;
    // values are kernel bond attributes, checked against the rtnl option table
    else if (!strcasecmp("bond-mode", sub->name) || !strcasecmp("bond_mode", sub->name)) {
      if (sub->argc != 1 || bond_opt_check("mode", sub->argv[0], sub->name) != 0) goto fail;
      free(iface->bond_mode);
      iface->bond_mode = strdup(sub->argv[0]);
    } else if (!strcasecmp("bond-slaves", sub->name) || !strcasecmp("bond_slaves", sub->name)) {
      if (sub->argc < 1) {
        cfg_error("`bond-slaves` expects at least 1 arg");
        goto fail;
      }
      free(iface->bond_slaves);
      iface->bond_slaves = join_args(sub);
    } else if (!strcasecmp("bond-primary", sub->name) || !strcasecmp("bond_primary", sub->name)) {
      if (sub->argc != 1 || bond_opt_check("primary", sub->argv[0], sub->name) != 0) goto fail;
      free(iface->bond_primary);
      iface->bond_primary = strdup(sub->argv[0]);
    } else if (!strcasecmp("bond-miimon", sub->name) || !strcasecmp("bond_miimon", sub->name)) {
      long num;
      if (sub->argc != 1 || num_value(sub->argv[0], 0, 2147483647L, &num) != 0) {
        cfg_error("`bond-miimon` expects a value in milliseconds");
        goto fail;
      }
      iface->bond_miimon = (int)num;
    } else if (!strcasecmp("bond-master", sub->name) || !strcasecmp("bond_master", sub->name)) {
      // legacy slave-side form: this iface joins the named bond
      if (sub->argc != 1) {
        cfg_error("`bond-master` expects 1 arg (bond device name)");
        goto fail;
      }
      free(iface->bond_master);
      iface->bond_master = strdup(sub->argv[0]);
    } else if (!strncasecmp(sub->name, "bond-", 5) || !strncasecmp(sub->name, "bond_", 5)) {
      // rest of the family: same-named kernel bond attributes
      if (sub->argc != 1 || bond_opt_check(sub->name + 5, sub->argv[0], sub->name) != 0) goto fail;
      iface_add_bond_opt(iface, sub->name + 5, sub->argv[0]);
    }
    // unknown option: no error (interfaces(5))
    cnf_directive_free(sub);
  }

// iface: list-owned; sub: self-read; dir: registry-owned
fail:
  cnf_directive_free(sub);
  return NULL;
}

void ifaces_register(void) {
  struct cfg_ns *ns = cfg_ns_get("interfaces");
  cfg_register_directive(ns, "auto", cfg_parse_auto);
  cfg_register_directive(ns, "allow-auto", cfg_parse_auto);
  cfg_register_directive(ns, "allow-hotplug", cfg_parse_auto);
  cfg_register_directive(ns, "iface", cfg_parse_iface);
  cfg_register_directive(ns, "rename", cfg_parse_rename);
  cfg_register_directive(ns, "mapping", cfg_parse_mapping);
  cfg_register_directive(ns, "no-auto-down", cfg_parse_no_auto_down);
  cfg_register_directive(ns, "no-scripts", cfg_parse_no_scripts);
}
