#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>

#include "rxi/log.h"

#include "config/ifaces.h"
#include "configure.h"
#include "dhcp.h"
#include "netlink/rtnl.h"

extern char **environ;

#define HOOK_OWN_MAX 96
#define HOOK_ENV_MAX (HOOK_OWN_MAX + 64)

// own: malloc'd K=V strings (freed by hook_env_free); final: execve vector
// (own + borrowed environ)
struct hook_env {
  char *own[HOOK_OWN_MAX];
  int   n_own;
  char *final[HOOK_ENV_MAX];
};

static void hook_env_put(struct hook_env *e, const char *key, const char *val) {
  char *buf;

  if (e->n_own >= HOOK_OWN_MAX) return;
  if (asprintf(&buf, "%s=%s", key, val) < 0) return;
  e->own[e->n_own++] = buf;
}

static int own_defines(struct hook_env *e, const char *key, size_t klen) {
  for (int i = 0; i < e->n_own; i++) {
    if (!strncmp(e->own[i], key, klen) && e->own[i][klen] == '=') return 1;
  }
  return 0;
}

static void hook_env_finalize(struct hook_env *e) {
  int n = 0;

  for (int i = 0; i < e->n_own && n < HOOK_ENV_MAX - 1; i++) e->final[n++] = e->own[i];
  for (char **p = environ; *p && n < HOOK_ENV_MAX - 1; p++) {
    char *eq = strchr(*p, '=');
    if (!eq) continue;
    if (own_defines(e, *p, (size_t)(eq - *p))) continue;
    e->final[n++] = *p;
  }
  e->final[n] = NULL;
}

static void hook_env_free(struct hook_env *e) {
  for (int i = 0; i < e->n_own; i++) free(e->own[i]);
  e->n_own = 0;
}

// option name -> IF_<OPTION>: upper, '-' -> '_', other non-alnum dropped (interfaces(5))
static void opt_var_name(const char *src, char *out, size_t len) {
  size_t o = 0;
  for (const char *p = src; *p && o + 1 < len; p++) {
    char c = *p;
    if (c == '-') c = '_';
    if (!isalnum((unsigned char)c) && c != '_') continue;
    out[o++] = (char)toupper((unsigned char)c);
  }
  out[o] = '\0';
}

// upstream static exports IF_ADDRESS unprefixed + IF_NETMASK/IF_BROADCAST from CIDR len (interfaces(5))
static void derive_v4_env(struct hook_env *e, const char *addr_cidr, int have_netmask, int have_broadcast) {
  unsigned a0, a1, a2, a3;
  int      len;
  char     buf[64];

  if (sscanf(addr_cidr, "%u.%u.%u.%u/%d", &a0, &a1, &a2, &a3, &len) != 5) return;
  if (len < 0 || len > 32 || a0 > 255 || a1 > 255 || a2 > 255 || a3 > 255) return;
  uint32_t raw  = (a0 << 24) | (a1 << 16) | (a2 << 8) | a3;
  uint32_t mask = len == 0 ? 0 : (0xFFFFFFFFu << (32 - len));
  if (!have_netmask) {
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (mask >> 24) & 255, (mask >> 16) & 255, (mask >> 8) & 255, mask & 255);
    hook_env_put(e, "IF_NETMASK", buf);
  }
  if (!have_broadcast) {
    uint32_t b = raw | ~mask;
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (b >> 24) & 255, (b >> 16) & 255, (b >> 8) & 255, b & 255);
    hook_env_put(e, "IF_BROADCAST", buf);
  }
}

static void hook_env_build(
  struct hook_env          *e,
  const struct linkd_iface *iface,
  const char               *ifname,
  const char               *phase,
  const char               *mode
) {
  char var[72];
  char stripped[128];
  int  have_netmask = 0, have_broadcast = 0;

  e->n_own = 0;
  hook_env_put(e, "IFACE", ifname);
  hook_env_put(e, "LOGICAL", iface->name);
  hook_env_put(e, "ADDRIFACE", ifname);
  hook_env_put(e, "ADDRFAM", iface->family ? iface->family : "");
  hook_env_put(e, "METHOD", iface->method ? iface->method : "static");
  hook_env_put(e, "MODE", mode);
  hook_env_put(e, "PHASE", phase);
  hook_env_put(e, "VERBOSITY", "0");
  for (const struct iface_option *o = iface->options; o; o = o->next) {
    if (!strcasecmp(o->name, "netmask"))
      have_netmask = 1;
    else if (!strcasecmp(o->name, "broadcast"))
      have_broadcast = 1;
  }
  for (const struct iface_option *o = iface->options; o; o = o->next) {
    if (!strcasecmp(o->name, "address")) {
      size_t l = strcspn(o->value, "/");
      if (l >= sizeof(stripped)) l = sizeof(stripped) - 1;
      memcpy(stripped, o->value, l);
      stripped[l] = '\0';
      hook_env_put(e, "IF_ADDRESS", stripped);
      derive_v4_env(e, o->value, have_netmask, have_broadcast);
      continue;
    }
    opt_var_name(o->name, var + 3, sizeof(var) - 3);
    memcpy(var, "IF_", 3);
    hook_env_put(e, var, o->value ? o->value : "");
  }
}

static int run_hook(char *cmd, struct hook_env *e) {
  pid_t pid;
  int   status;

  log_info("configure: hook: %s", cmd);
  pid = fork();
  if (pid < 0) {
    log_warn("configure: hook fork: %s", strerror(errno));
    return -1;
  }
  if (pid == 0) {
    char  sh[]   = "/bin/sh";
    char  flag[] = "-c";
    char *argv[] = {sh, flag, cmd, NULL};
    signal(SIGPIPE, SIG_DFL);
    execve("/bin/sh", argv, e->final);
    _exit(127);
  }
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      log_warn("configure: hook waitpid: %s", strerror(errno));
      return -1;
    }
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    log_warn("configure: hook `%s` failed", cmd);
    return -1;
  }
  return 0;
}

static int run_phase(
  struct iface_hook        *list,
  const struct linkd_iface *iface,
  const char               *ifname,
  const char               *phase,
  const char               *mode
) {
  struct hook_env e;
  int             rc = 0;

  if (!list) return 0;
  e.n_own = 0;
  hook_env_build(&e, iface, ifname, phase, mode);
  hook_env_finalize(&e);
  for (; list; list = list->next) {
    if (run_hook(list->cmd, &e) != 0) {
      rc = -1;
      break;
    }
  }
  hook_env_free(&e);
  return rc;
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

enum applied_state {
  ST_APPLIED,
  ST_TORNDOWN,
};

// dynamic applied-state list, insertion order kept (ifdown -a order = state
// file order); mirrors the dhcp restart list; no fixed cap
struct applied_ent {
  char                name[IF_NAMESIZE];
  enum applied_state  state;
  struct applied_ent *next;
};

static struct applied_ent *applied;

static struct applied_ent *applied_find(const char *name) {
  for (struct applied_ent *a = applied; a; a = a->next) {
    if (!strcmp(a->name, name)) return a;
  }
  return NULL;
}

// insert as APPLIED; NULL on OOM, loudly
static struct applied_ent *applied_add(const char *name, enum applied_state state) {
  struct applied_ent **tail = &applied;
  struct applied_ent  *a    = calloc(1, sizeof(*a));

  if (!a) {
    log_error("configure: applied list alloc failed for %s", name);
    return NULL;
  }
  snprintf(a->name, sizeof(a->name), "%s", name);
  a->state = state;
  while (*tail) tail = &(*tail)->next;
  *tail = a;
  return a;
}

static void applied_unlink(struct applied_ent *victim) {
  struct applied_ent **pp = &applied;

  while (*pp) {
    if (*pp == victim) {
      *pp = victim->next;
      free(victim);
      return;
    }
    pp = &(*pp)->next;
  }
}

int iface_is_applied(const char *ifname) {
  struct applied_ent *a = applied_find(ifname);

  return a && a->state == ST_APPLIED;
}

void iface_applied_set(const char *ifname) {
  struct applied_ent *a = applied_find(ifname);

  if (a)
    a->state = ST_APPLIED;
  else
    (void)applied_add(ifname, ST_APPLIED);
}

void iface_applied_clear(const char *ifname) {
  struct applied_ent *a = applied_find(ifname);

  if (a) applied_unlink(a);
}

// mark of an issued teardown; its self-caused down event consumes the mark
void iface_teardown_mark(const char *ifname) {
  struct applied_ent *a = applied_find(ifname);

  if (a)
    a->state = ST_TORNDOWN;
  else
    (void)applied_add(ifname, ST_TORNDOWN);
}

int iface_consume_teardown(const char *ifname) {
  struct applied_ent *a = applied_find(ifname);

  if (a && a->state == ST_TORNDOWN) {
    applied_unlink(a);
    return 1;
  }
  return 0;
}

// ifdown -a: tear down every applied iface in insertion order. next is saved
// because teardown may unlink nodes; a marked node flips to TORNDOWN and is
// skipped by the state test rather than revisited.
void iface_down_all(void) {
  struct applied_ent *a = applied;

  while (a) {
    struct applied_ent *next = a->next;
    if (a->state == ST_APPLIED) iface_teardown(a->name);
    a = next;
  }
}

// interfaces(5) pre-up failure state: not configured, link not up
static int configure_abort(const char *ifname) {
  if (if_nametoindex(ifname)) rtnl_link_down(ifname);
  iface_applied_clear(ifname);
  return 1;
}

int iface_configure(const char *ifname) {
  struct linkd_iface *iface = ifaces_find(ifname);
  if (!iface) return 0;

  // interfaces(5) pre-up: failure aborts, no bring-up, not configured
  if (run_phase(iface->pre_up, iface, ifname, "pre-up", "start") != 0) return configure_abort(ifname);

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
        return configure_abort(ifname);
      }
    }
  }

  if (iface_is_bond(iface)) {
    struct rtnl_link_new cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.name = ifname;
    cfg.kind = "bond";
    if (bond_opts_into(&cfg, iface) != 0) return configure_abort(ifname);
    if (!if_nametoindex(ifname)) {
      log_info("configure: %s bond", ifname);
      if (rtnl_link_add(&cfg) != 0) {
        log_error("configure: %s bond create failed: %s", ifname, strerror(errno));
        return configure_abort(ifname);
      }
    } else if (cfg.bond_n > 0 && rtnl_bond_opts_set(ifname, &cfg) != 0) {
      log_error("configure: %s bond options failed: %s", ifname, strerror(errno));
      return configure_abort(ifname);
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
        return configure_abort(ifname);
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
      return configure_abort(ifname);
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
  // set before post-up: failure below keeps it (interfaces(5))
  iface_applied_set(ifname);
  if (run_phase(iface->post_up, iface, ifname, "post-up", "start") != 0) return 2;
  return 0;
}

// kernel flushes addrs/routes on link-down; a master delete releases members
// explicit kind directive: device deleted (ifupdown2 addon _down, bridge-utils
// delbr, vlan if-post-down hook). Name match, addressing-only: down only
static void iface_down(struct linkd_iface *iface) {
  const char *ifname = iface->name;

  if (run_phase(iface->pre_down, iface, ifname, "pre-down", "stop") != 0) return;
  dhcp_stop(ifname);
  rtnl_link_down(ifname);
  iface_teardown_mark(ifname);
  if (iface_is_bond(iface) && iface->bond_slaves) bond_for_each_slave(iface->bond_slaves, NULL);
  if (iface_owns_device(iface)) iface_del_created(ifname);
  run_phase(iface->post_down, iface, ifname, "post-down", "stop");
}

void iface_teardown(const char *ifname) {
  struct linkd_iface *iface = ifaces_find(ifname);
  if (iface) iface_down(iface);
}

void iface_teardown_removed(struct linkd_iface *iface) {
  if (iface) iface_down(iface);
}
