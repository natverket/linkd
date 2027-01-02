#define _GNU_SOURCE

#include <arpa/inet.h>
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

// dynamic hook env vectors: own = malloc'd K=V strings (freed by
// hook_env_free); final = execve vector (own + borrowed environ)
struct hook_env {
  char **own;
  size_t n_own;
  size_t cap_own;
  char **final;
};

static int hook_env_own_push(struct hook_env *env, const char *key, const char *val) {
  char *buf;

  if (asprintf(&buf, "%s=%s", key, val) < 0) return -1;
  if (env->n_own == env->cap_own) {
    size_t want  = env->cap_own ? env->cap_own * 2 : 32;
    char **grown = realloc(env->own, want * sizeof(*grown));
    if (!grown) {
      free(buf);
      return -1;
    }
    env->own     = grown;
    env->cap_own = want;
  }
  env->own[env->n_own++] = buf;
  return 0;
}

static void hook_env_put(struct hook_env *env, const char *key, const char *val) {
  if (hook_env_own_push(env, key, val) != 0) log_warn("configure: hook env allocation failed for %s", key);
}

static int own_defines(struct hook_env *env, const char *key, size_t klen) {
  for (size_t i = 0; i < env->n_own; i++) {
    if (!strncmp(env->own[i], key, klen) && env->own[i][klen] == '=') return 1;
  }
  return 0;
}

static void hook_env_finalize(struct hook_env *env) {
  size_t envc = 0;
  size_t want = env->n_own;

  for (char **entry = environ; *entry; entry++) {
    if (strchr(*entry, '=')) want++;
  }
  free(env->final);
  env->final = calloc(want + 1, sizeof(*env->final));
  if (!env->final) {
    log_warn("configure: hook env vector alloc failed");
    return;
  }
  for (size_t i = 0; i < env->n_own; i++) env->final[envc++] = env->own[i];
  for (char **entry = environ; *entry; entry++) {
    char *eq = strchr(*entry, '=');
    if (!eq) continue;
    size_t klen = (size_t)(eq - *entry);
    if (own_defines(env, *entry, klen)) continue;
    env->final[envc++] = *entry;
  }
  env->final[envc] = NULL;
}

static void hook_env_free(struct hook_env *env) {
  for (size_t i = 0; i < env->n_own; i++) free(env->own[i]);
  free(env->own);
  free(env->final);
  env->own     = NULL;
  env->final   = NULL;
  env->n_own   = 0;
  env->cap_own = 0;
}

// option name -> IF_<OPTION>: upper, '-' -> '_', other non-alnum dropped (interfaces(5))
static void opt_var_name(const char *src, char *out, size_t len) {
  size_t pos = 0;
  for (const char *walk = src; *walk && pos + 1 < len; walk++) {
    char ch = *walk;
    if (ch == '-') ch = '_';
    if (!isalnum((unsigned char)ch) && ch != '_') continue;
    out[pos++] = (char)toupper((unsigned char)ch);
  }
  out[pos] = '\0';
}

// upstream static exports IF_ADDRESS unprefixed + IF_NETMASK/IF_BROADCAST from CIDR len (interfaces(5))
static void derive_v4_env(struct hook_env *env, const char *addr_cidr, int have_netmask, int have_broadcast) {
  unsigned a0, a1, a2, a3;
  int      len;
  char     buf[64];

  if (sscanf(addr_cidr, "%u.%u.%u.%u/%d", &a0, &a1, &a2, &a3, &len) != 5) return;
  if (len < 0 || len > 32 || a0 > 255 || a1 > 255 || a2 > 255 || a3 > 255) return;
  uint32_t raw  = (a0 << 24) | (a1 << 16) | (a2 << 8) | a3;
  uint32_t mask = len == 0 ? 0 : (0xFFFFFFFFu << (32 - len));
  if (!have_netmask) {
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (mask >> 24) & 255, (mask >> 16) & 255, (mask >> 8) & 255, mask & 255);
    hook_env_put(env, "IF_NETMASK", buf);
  }
  if (!have_broadcast) {
    uint32_t bcast = raw | ~mask;
    snprintf(
      buf,
      sizeof(buf),
      "%u.%u.%u.%u",
      (bcast >> 24) & 255,
      (bcast >> 16) & 255,
      (bcast >> 8) & 255,
      bcast & 255
    );
    hook_env_put(env, "IF_BROADCAST", buf);
  }
}

static void hook_env_build(
  struct hook_env          *env,
  const struct linkd_iface *iface,
  const char               *ifname,
  const char               *phase,
  const char               *mode
) {
  char var[72];
  char stripped[128];
  int  have_netmask = 0, have_broadcast = 0;

  memset(env, 0, sizeof(*env));
  hook_env_put(env, "IFACE", ifname);
  hook_env_put(env, "LOGICAL", iface->name);
  hook_env_put(env, "ADDRIFACE", ifname);
  hook_env_put(env, "ADDRFAM", iface->family ? iface->family : "");
  hook_env_put(env, "METHOD", iface->method ? iface->method : "static");
  hook_env_put(env, "MODE", mode);
  hook_env_put(env, "PHASE", phase);
  hook_env_put(env, "VERBOSITY", "0");
  for (const struct iface_option *opt = iface->options; opt; opt = opt->next) {
    if (!strcasecmp(opt->name, "netmask"))
      have_netmask = 1;
    else if (!strcasecmp(opt->name, "broadcast"))
      have_broadcast = 1;
  }
  for (const struct iface_option *opt = iface->options; opt; opt = opt->next) {
    if (!strcasecmp(opt->name, "address")) {
      size_t cut = strcspn(opt->value, "/");
      if (cut >= sizeof(stripped)) cut = sizeof(stripped) - 1;
      memcpy(stripped, opt->value, cut);
      stripped[cut] = '\0';
      hook_env_put(env, "IF_ADDRESS", stripped);
      derive_v4_env(env, opt->value, have_netmask, have_broadcast);
      continue;
    }
    opt_var_name(opt->name, var + 3, sizeof(var) - 3);
    memcpy(var, "IF_", 3);
    hook_env_put(env, var, opt->value ? opt->value : "");
  }
}

static int run_hook(char *cmd, struct hook_env *env) {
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
    execve("/bin/sh", argv, env->final);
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
  struct hook_env env;
  int             rc = 0;

  if (!list) return 0;
  memset(&env, 0, sizeof(env));
  hook_env_build(&env, iface, ifname, phase, mode);
  hook_env_finalize(&env);
  for (; list; list = list->next) {
    if (run_hook(list->cmd, &env) != 0) {
      rc = -1;
      break;
    }
  }
  hook_env_free(&env);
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
  for (struct applied_ent *ent = applied; ent; ent = ent->next) {
    if (!strcmp(ent->name, name)) return ent;
  }
  return NULL;
}

// insert; NULL on OOM, logged by applied_add
static struct applied_ent *applied_add(const char *name, enum applied_state state) {
  struct applied_ent **tail = &applied;
  struct applied_ent  *ent  = calloc(1, sizeof(*ent));

  if (!ent) {
    log_error("configure: applied list alloc failed for %s", name);
    return NULL;
  }
  snprintf(ent->name, sizeof(ent->name), "%s", name);
  ent->state = state;
  while (*tail) tail = &(*tail)->next;
  *tail = ent;
  return ent;
}

static void applied_unlink(struct applied_ent *victim) {
  struct applied_ent **link = &applied;

  while (*link) {
    if (*link == victim) {
      *link = victim->next;
      free(victim);
      return;
    }
    link = &(*link)->next;
  }
}

int iface_is_applied(const char *ifname) {
  struct applied_ent *ent = applied_find(ifname);

  return ent && ent->state == ST_APPLIED;
}

void iface_applied_set(const char *ifname) {
  struct applied_ent *ent = applied_find(ifname);

  if (ent)
    ent->state = ST_APPLIED;
  else
    (void)applied_add(ifname, ST_APPLIED);
}

void iface_applied_clear(const char *ifname) {
  struct applied_ent *ent = applied_find(ifname);

  if (ent) applied_unlink(ent);
}

// mark of an issued teardown; its self-caused down event consumes the mark
void iface_teardown_mark(const char *ifname) {
  struct applied_ent *ent = applied_find(ifname);

  if (ent)
    ent->state = ST_TORNDOWN;
  else
    (void)applied_add(ifname, ST_TORNDOWN);
}

int iface_consume_teardown(const char *ifname) {
  struct applied_ent *ent = applied_find(ifname);

  if (ent && ent->state == ST_TORNDOWN) {
    applied_unlink(ent);
    return 1;
  }
  return 0;
}

// ifdown -a: tear down every applied iface in insertion order; next is saved
// because iface_teardown marks (not unlinks) the node mid-iteration
void iface_down_all(void) {
  struct applied_ent *ent = applied;

  while (ent) {
    struct applied_ent *next = ent->next;
    // no-auto-down: skipped by ifdown -a (interfaces(5); main.c no_auto_down_int)
    if (ent->state == ST_APPLIED && !ifaces_no_auto_down(ent->name)) iface_teardown(ent->name);
    ent = next;
  }
}

// interfaces(5) pre-up failure state: not configured, link not up
static int configure_abort(const char *ifname) {
  if (if_nametoindex(ifname)) rtnl_link_down(ifname);
  iface_applied_clear(ifname);
  return 1;
}

// rename on ifup call (interfaces(5) INTERFACE RENAMING; ifupdown 0.8.41
// main.c do_rename against the stale ifaddrs snapshot; missing CUR skips)
const char *configure_rename_apply(const char *ifname, char *buf, size_t buflen) {
  for (const struct iface_rename *entry = ifaces_renames(); entry; entry = entry->next) {
    int cur_side = !strcmp(entry->cur, ifname);
    int stale    = 0;
    if (cur_side && !strcmp(entry->cur, entry->newname)) continue;
    if (!cur_side && strcmp(entry->newname, ifname)) continue;
    for (const struct iface_rename *earlier = ifaces_renames(); earlier != entry; earlier = earlier->next)
      if (!strcmp(earlier->newname, entry->cur)) stale = 1;
    if (if_nametoindex(entry->cur) && !stale) {
      if (rtnl_link_set_name(entry->cur, entry->newname) != 0) {
        log_error("configure: rename %s to %s failed: %s", entry->cur, entry->newname, strerror(errno));
        return NULL;
      }
      log_info("configure: renamed %s to %s", entry->cur, entry->newname);
    }
    if (cur_side && if_nametoindex(entry->newname)) {
      snprintf(buf, buflen, "%s", entry->newname);
      ifname = buf;
    }
  }
  return ifname;
}

// compute_v4_broadcast + inet.defn implicit "broadcast +" default
// (archcommon.c): unresolved + / - stay literal so the kernel add fails
// like ip's does
static const char *
broadcast4(const struct linkd_iface *iface, const struct iface_addr *addr, char *out, size_t outlen) {
  const char *want = iface->broadcast ? iface->broadcast : "+";
  if (strcmp(want, "+") && strcmp(want, "-")) return want;

  char   base[INET6_ADDRSTRLEN];
  size_t cut = strcspn(addr->address, "/");
  if (cut >= sizeof(base)) return want;
  memcpy(base, addr->address, cut);
  base[cut] = '\0';

  struct in_addr local;
  if (inet_pton(AF_INET, base, &local) != 1) return want;
  uint32_t mask;
  if (addr->address[cut] == '/') {
    if (!isdigit((unsigned char)addr->address[cut + 1])) return want;
    int bits = atoi(addr->address + cut + 1);
    if (bits < 0 || bits > 32) return want;
    mask = bits == 0 ? 0 : ~0u << (32 - bits);
  } else if (addr->netmask) {
    struct in_addr m;
    if (inet_pton(AF_INET, addr->netmask, &m) == 1)
      mask = ntohl(m.s_addr);
    else if (isdigit((unsigned char)addr->netmask[0])) {
      int bits = atoi(addr->netmask);
      if (bits < 0 || bits > 32) return want;
      mask = bits == 0 ? 0 : ~0u << (32 - bits);
    } else
      return want;
  } else
    return want;

  uint32_t host = ntohl(local.s_addr);
  uint32_t bcast;
  if (mask == 0xfffffffe)
    bcast = want[0] == '+' ? 0xffffffffu : 0;
  else
    bcast = want[0] == '+' ? (host | ~mask) : (host & mask);

  struct in_addr result;
  result.s_addr = htonl(bcast);
  if (inet_ntop(AF_INET, &result, out, (socklen_t)outlen) == NULL) return want;
  return out;
}

int iface_configure(const char *ifname) {
  char                renamed[IF_NAMESIZE];
  struct linkd_iface *iface;
  ifname = configure_rename_apply(ifname, renamed, sizeof(renamed));
  if (!ifname) return 1;
  iface = ifaces_find(ifname);
  if (!iface) return 0;

  // interfaces(5) pre-up: failure aborts, no bring-up, not configured
  if (run_phase(iface->pre_up, iface, ifname, "pre-up", "start") != 0) return configure_abort(ifname);

  // pre-up may create the device (slattach form; ifupdown main.c); absent: fail loudly
  if (!iface_owns_device(iface) && !if_nametoindex(ifname)) {
    log_error("configure: %s absent after pre-up, not configured", ifname);
    return 1;
  }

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
    cfg.vxlan_local    = iface->vxlan_local;
    cfg.vxlan_remote   = iface->vxlan_group;
    cfg.vxlan_dev      = iface->vxlan_physdev;
    cfg.vxlan_port     = (uint16_t)(iface->vxlan_port ? iface->vxlan_port : 4789); // vxlan.py default
    cfg.vxlan_ttl      = iface->vxlan_ttl;
    cfg.vxlan_tos      = iface->vxlan_tos;
    cfg.vxlan_ageing   = (uint32_t)iface->vxlan_ageing; // 0 unset (vxlan.py falsy)
    cfg.vxlan_udp_csum = iface->vxlan_udp_csum;
    cfg.vxlan_learning = iface->vxlan_learning;
    if (cfg.vxlan_remote && cfg.vxlan_local && (!!strchr(cfg.vxlan_remote, ':')) != (!!strchr(cfg.vxlan_local, ':'))) {
      log_error("configure: %s vxlan group and vxlan-local-tunnelip address families differ", ifname);
      return configure_abort(ifname);
    }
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

  // inet6.defn sets address before addr add; inet.defn after
  int v6 = iface->family && !strcasecmp(iface->family, "inet6");
  if (v6) {
    if (iface->mtu && rtnl_link_set_mtu(ifname, iface->mtu) != 0) {
      log_error("configure: %s mtu failed: %s", ifname, strerror(errno));
      return configure_abort(ifname);
    }
    if (iface->hwaddress && rtnl_link_set_hwaddr(ifname, iface->hwaddress) != 0) {
      log_error("configure: %s hwaddress failed: %s", ifname, strerror(errno));
      return configure_abort(ifname);
    }
  }

  if (iface_method_is(iface, "dhcp")) {
    if (dhcp_start(ifname) != 0) log_error("configure: dhcp failed for %s", ifname);
  }
  if (!iface_method_is(iface, "manual")) {
    for (struct iface_addr *addr = iface->addrs; addr; addr = addr->next) {
      char        bc[INET6_ADDRSTRLEN];
      const char *broadcast = NULL;
      const char *peer      = iface->pointopoint;
      if (!v6) broadcast = broadcast4(iface, addr, bc, sizeof(bc));
      log_info("configure: addr %s dev %s", addr->address, ifname);
      if (rtnl_addr_add_inet(ifname, addr->address, addr->netmask, broadcast, v6 ? NULL : peer, iface->scope) != 0) {
        log_error("configure: %s addr %s failed: %s", ifname, addr->address, strerror(errno));
        return configure_abort(ifname);
      }
    }
  }
  if (iface->gateway) {
    log_info("configure: gateway %s via %s", iface->gateway, ifname);
    if (rtnl_route_add_default(iface->gateway, ifname, iface->metric) != 0)
      log_error("configure: %s default route via %s failed: %s", ifname, iface->gateway, strerror(errno));
  }
  if (!v6) {
    if (iface->mtu && rtnl_link_set_mtu(ifname, iface->mtu) != 0) {
      log_error("configure: %s mtu failed: %s", ifname, strerror(errno));
      return configure_abort(ifname);
    }
    if (iface->hwaddress && rtnl_link_set_hwaddr(ifname, iface->hwaddress) != 0) {
      log_error("configure: %s hwaddress failed: %s", ifname, strerror(errno));
      return configure_abort(ifname);
    }
  }
  // set before post-up: post-up failure keeps link state (interfaces(5))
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
