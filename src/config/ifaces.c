#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "finwo/cnfparse.h"

#include "netlink/rtnl.h"
#include "util/config.h"

#include "ifaces.h"

static struct linkd_iface *ifaces      = NULL;
static struct linkd_iface *ifaces_tail = NULL;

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
  ifc->bond_miimon       = -1;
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
    free(cur->vrf_master);
    free(cur->vxlan_local_addr);
    free(cur->vxlan_remote_addr);
    free(cur->vxlan_dev);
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
  return list;
}

void ifaces_free(void) {
  ifaces_free_list(ifaces_detach());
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
static int num_value(const char *s, long min, long max, long *out) {
  char *end = NULL;
  long  v   = strtol(s, &end, 10);
  if (!end || *end || v < min || v > max) return -1;
  *out = v;
  return 0;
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

// `iface <name> [inet|inet6 <method>]`
struct cnf_directive *cfg_parse_iface(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse) {
  struct linkd_iface   *iface;
  struct cnf_directive *sub = NULL;
  (void)udata_reg;
  (void)udata_parse;

  if (dir->argc < 1 || dir->argc > 3) {
    cfg_error("`iface` directive: expected `iface <name>` or `iface <name> inet <method>`");
    goto fail;
  }

  const char *name   = dir->argv[0];
  const char *family = NULL;
  const char *method = NULL;

  if (dir->argc == 1) {
    // bare form: static, no family
    method = "static";
  } else if (dir->argc == 3) {
    // `inet|inet6 <method>` form
    family = dir->argv[1];
    method = dir->argv[2];
    if (strcasecmp(family, "inet") && strcasecmp(family, "inet6")) {
      cfg_error("`iface %s` unknown family: %s (expected inet/inet6)", name, family);
      goto fail;
    }
  } else {
    cfg_error("`iface` directive: expected `iface <name>` or `iface <name> inet <method>`");
    goto fail;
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
    if (!sub) return NULL; // NULL: EOF (cnf_errno 0) or error; end stanza

    // stanza boundary: top-level keywords end it (interfaces(5) FILE FORMAT)
    if (!strcasecmp(sub->name, "auto") || !strcasecmp(sub->name, "allow-auto") ||
        !strcasecmp(sub->name, "allow-hotplug") || !strcasecmp(sub->name, "iface") ||
        !strcasecmp(sub->name, "mapping") || !strcasecmp(sub->name, "source") ||
        !strcasecmp(sub->name, "source-directory") || !strcasecmp(sub->name, "rename")) {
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
      if (sub->argc != 1) {
        cfg_error("`hwaddress` expects 1 arg");
        goto fail;
      }
      free(iface->hwaddress);
      iface->hwaddress = strdup(sub->argv[0]);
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
        long  v   = strtol(sub->argv[0], &end, 10);
        if (!end || *end || v <= 0 || v > 2147483647L) {
          cfg_error("`vrf-table` expects a positive table id or `auto`, got `%s`", sub->argv[0]);
          goto fail;
        }
        if (v == 253 || v == 254 || v == 255) {
          cfg_error("`vrf-table` %ld is a reserved table (default/main/local)", v);
          goto fail;
        }
        iface->vrf_table = (int)v;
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
    // `vxlan-*` family (ifupdown2): a VXLAN device, created through netlink
    else if (!strcasecmp("vxlan-id", sub->name) || !strcasecmp("vxlan_id", sub->name)) {
      long v;
      if (sub->argc != 1 || num_value(sub->argv[0], 0, 16777215, &v) != 0) {
        cfg_error("`vxlan-id` expects a VNI 0-16777215");
        goto fail;
      }
      iface->vxlan_id = (int)v;
    } else if (!strcasecmp("vxlan-local-addr", sub->name) || !strcasecmp("vxlan_local_addr", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`vxlan-local-addr` expects 1 arg");
        goto fail;
      }
      free(iface->vxlan_local_addr);
      iface->vxlan_local_addr = strdup(sub->argv[0]);
    } else if (!strcasecmp("vxlan-remote-addr", sub->name) || !strcasecmp("vxlan_remote_addr", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`vxlan-remote-addr` expects 1 arg");
        goto fail;
      }
      free(iface->vxlan_remote_addr);
      iface->vxlan_remote_addr = strdup(sub->argv[0]);
    } else if (!strcasecmp("vxlan-dev", sub->name) || !strcasecmp("vxlan_dev", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`vxlan-dev` expects 1 arg");
        goto fail;
      }
      free(iface->vxlan_dev);
      iface->vxlan_dev = strdup(sub->argv[0]);
    } else if (!strcasecmp("vxlan-port", sub->name) || !strcasecmp("vxlan_port", sub->name)) {
      long v;
      if (sub->argc != 1 || num_value(sub->argv[0], 1, 65535, &v) != 0) {
        cfg_error("`vxlan-port` expects a UDP port 1-65535");
        goto fail;
      }
      iface->vxlan_port = (int)v;
    } else if (!strcasecmp("vxlan-learning", sub->name) || !strcasecmp("vxlan_learning", sub->name)) {
      if (sub->argc != 1) {
        cfg_error("`vxlan-learning` expects 1 arg (yes/no)");
        goto fail;
      }
      if (!strcasecmp(sub->argv[0], "yes") || !strcasecmp(sub->argv[0], "on") || !strcasecmp(sub->argv[0], "1"))
        iface->vxlan_learning = 1;
      else if (!strcasecmp(sub->argv[0], "no") || !strcasecmp(sub->argv[0], "off") || !strcasecmp(sub->argv[0], "0"))
        iface->vxlan_learning = 0;
      else {
        cfg_error("`vxlan-learning` expects yes/no");
        goto fail;
      }
    } else if (!strcasecmp("vxlan-ttl", sub->name) || !strcasecmp("vxlan_ttl", sub->name)) {
      long v;
      if (sub->argc != 1 || num_value(sub->argv[0], 0, 255, &v) != 0) {
        cfg_error("`vxlan-ttl` expects a value 0-255");
        goto fail;
      }
      iface->vxlan_ttl = (int)v;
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
      long v;
      if (sub->argc != 1 || num_value(sub->argv[0], 0, 2147483647L, &v) != 0) {
        cfg_error("`bond-miimon` expects a value in milliseconds");
        goto fail;
      }
      iface->bond_miimon = (int)v;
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
}
