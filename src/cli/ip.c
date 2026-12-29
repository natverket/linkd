#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <linux/if_addr.h>
#include <linux/if_arp.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "netlink/rtnl.h"
#include "registry.h"

// iproute2-shaped tool over rtnl.c. Exit codes: 0 ok, 1 operation failed
// (kernel errno named on stderr), 2 usage error.

static int opt_oneline;
static int opt_family = AF_UNSPEC;

static void ip_usage(FILE *f) {
  fprintf(
    f,
    "usage: ip [-4|-6] [-f inet|inet6|link] [-o] OBJECT COMMAND [ARGS]\n"
    "    ip link show [dev IF]\n"
    "    ip link set [dev] IF { up | down | mtu N | address AA | name NEW }\n"
    "    ip addr { add | del } IFADDR dev IF [label L] [scope S]\n"
    "    ip addr show [dev IF]\n"
    "    ip addr flush dev IF\n"
    "    ip route { add | del | replace | change } DEST [via GW] [dev IF] [src A] [metric N] [table T]\n"
    "    ip route show [table T]\n"
    "    ip route get DEST [from SRC]\n"
    "    ip neigh { add | del | replace } ADDR [lladdr LL] dev IF [state S]\n"
    "    ip neigh show [dev IF]\n"
  );
}

static int usage_err(const char *what) {
  fprintf(stderr, "ip: usage error: %s\n", what);
  ip_usage(stderr);
  return 2;
}

static int fail_op(const char *ctx) {
  fprintf(stderr, "ip: %s: %s\n", ctx, strerror(errno));
  return 1;
}

// --- growing record lists (dump targets) ---

static void *push_rec(void **arr, int *n, int *cap, size_t sz) {
  if (*n >= *cap) {
    int   c     = *cap ? *cap * 2 : 64;
    void *grown = realloc(*arr, sz * (size_t)c);
    if (!grown) return NULL;
    *arr = grown;
    *cap = c;
  }
  (*n)++;
  return (char *)*arr + sz * (size_t)(*n - 1);
}

struct link_list {
  struct rtnl_link_info *arr;
  int                    n, cap;
};
struct addr_list {
  struct rtnl_addr_rec *arr;
  int                   n, cap;
};

static int cb_link(const struct rtnl_link_info *i, void *ud) {
  struct link_list      *l = ud;
  struct rtnl_link_info *d = push_rec((void **)&l->arr, &l->n, &l->cap, sizeof(*d));
  if (!d) return -1;
  *d = *i;
  return 0;
}

static int cb_addr(const struct rtnl_addr_rec *r, void *ud) {
  struct addr_list     *l = ud;
  struct rtnl_addr_rec *d = push_rec((void **)&l->arr, &l->n, &l->cap, sizeof(*d));
  if (!d) return -1;
  *d = *r;
  return 0;
}

static const struct rtnl_link_info *link_find(const struct link_list *l, unsigned int ifindex) {
  for (int i = 0; i < l->n; i++) {
    if (l->arr[i].index == (int)ifindex) return &l->arr[i];
  }
  return NULL;
}

// AF_INET/AF_INET6 for a numeric literal (CIDR form allowed), 0 otherwise
static int lit_family(const char *s) {
  char            tmp[64];
  const char     *slash = strchr(s, '/');
  size_t          n     = slash ? (size_t)(slash - s) : strlen(s);
  struct in_addr  a4;
  struct in6_addr a6;

  if (n == 0 || n >= sizeof(tmp)) return 0;
  memcpy(tmp, s, n);
  tmp[n] = '\0';
  if (inet_pton(AF_INET, tmp, &a4) == 1) return AF_INET;
  if (inet_pton(AF_INET6, tmp, &a6) == 1) return AF_INET6;
  return 0;
}

static void name_or_num(char *buf, size_t len, const char *name, int num) {
  if (name)
    snprintf(buf, len, "%s", name);
  else
    snprintf(buf, len, "%d", num);
}

// --- name tables (numeric fallback: never resolve names) ---

static const char *scope_name(int s) {
  switch (s) {
  case 0:
    return "global";
  case 200:
    return "site";
  case 253:
    return "link";
  case 254:
    return "host";
  case 255:
    return "nowher";
  default:
    return NULL;
  }
}

static int scope_val(const char *arg, int *out) {
  static const struct {
    const char *name;
    int         val;
  } tab[] = {
    {"global", 0},
    {"universe", 0},
    {"site", 200},
    {"link", 253},
    {"host", 254},
    {"nowher", 255},
  };
  char         *end;
  unsigned long v;
  for (size_t i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
    if (!strcmp(arg, tab[i].name)) {
      *out = tab[i].val;
      return 0;
    }
  }
  v = strtoul(arg, &end, 0);
  if (end == arg || *end || v > 255) return -1;
  *out = (int)v;
  return 0;
}

static const char *route_proto_name(int p) {
  switch (p) {
  case RTPROT_REDIRECT:
    return "redirect";
  case RTPROT_KERNEL:
    return "kernel";
  case RTPROT_BOOT:
    return "boot";
  case RTPROT_STATIC:
    return "static";
  case RTPROT_GATED:
    return "gated";
  case RTPROT_RA:
    return "ra";
  case RTPROT_MRT:
    return "mrt";
  case RTPROT_ZEBRA:
    return "zebra";
  case RTPROT_BIRD:
    return "bird";
  case RTPROT_DNROUTED:
    return "dn_routed";
  case RTPROT_XORP:
    return "xorp";
  case RTPROT_NTK:
    return "ntk";
  case RTPROT_DHCP:
    return "dhcp";
  default:
    return NULL;
  }
}

static const char *route_scope_name(int s) {
  switch (s) {
  case RT_SCOPE_UNIVERSE:
    return "universe";
  case RT_SCOPE_SITE:
    return "site";
  case RT_SCOPE_LINK:
    return "link";
  case RT_SCOPE_HOST:
    return "host";
  case RT_SCOPE_NOWHERE:
    return "nowhere";
  default:
    return NULL;
  }
}

static const char *rtn_type_name(int t) {
  switch (t) {
  case RTN_UNSPEC:
    return "none";
  case RTN_UNICAST:
    return "unicast";
  case RTN_LOCAL:
    return "local";
  case RTN_BROADCAST:
    return "broadcast";
  case RTN_ANYCAST:
    return "anycast";
  case RTN_MULTICAST:
    return "multicast";
  case RTN_BLACKHOLE:
    return "blackhole";
  case RTN_UNREACHABLE:
    return "unreachable";
  case RTN_PROHIBIT:
    return "prohibit";
  case RTN_THROW:
    return "throw";
  case RTN_NAT:
    return "nat";
  case RTN_XRESOLVE:
    return "xresolve";
  default:
    return NULL;
  }
}

static int rtn_type_val(const char *arg, int *out) {
  for (int t = RTN_UNSPEC; t <= RTN_XRESOLVE; t++) {
    if (rtn_type_name(t) && !strcmp(arg, rtn_type_name(t))) {
      *out = t;
      return 0;
    }
  }
  return -1;
}

static const char *addr_proto_name(int p) {
  switch (p) {
  case IFAPROT_UNSPEC:
    return "unspec";
  case IFAPROT_KERNEL_LO:
    return "kernel_lo";
  case IFAPROT_KERNEL_RA:
    return "kernel_ra";
  case IFAPROT_KERNEL_LL:
    return "kernel_ll";
  default:
    return NULL;
  }
}

static const char *nud_name(int bit) {
  switch (bit) {
  case NUD_INCOMPLETE:
    return "INCOMPLETE";
  case NUD_REACHABLE:
    return "REACHABLE";
  case NUD_STALE:
    return "STALE";
  case NUD_DELAY:
    return "DELAY";
  case NUD_PROBE:
    return "PROBE";
  case NUD_FAILED:
    return "FAILED";
  case NUD_NOARP:
    return "NOARP";
  case NUD_PERMANENT:
    return "PERMANENT";
  default:
    return NULL;
  }
}

static int nud_val(const char *arg, int *out) {
  static const struct {
    const char *name;
    int         val;
  } tab[] = {
    {"none", 0},
    {"incomplete", NUD_INCOMPLETE},
    {"reachable", NUD_REACHABLE},
    {"stale", NUD_STALE},
    {"delay", NUD_DELAY},
    {"probe", NUD_PROBE},
    {"failed", NUD_FAILED},
    {"noarp", NUD_NOARP},
    {"permanent", NUD_PERMANENT},
  };
  for (size_t i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
    if (!strcasecmp(arg, tab[i].name)) {
      *out = tab[i].val;
      return 0;
    }
  }
  return -1;
}

// --- link printing ---

static void print_if_flags(FILE *f, unsigned int flags, int mdown) {
  static const struct {
    unsigned int bit;
    const char  *name;
  } tab[] = {
    {IFF_LOOPBACK, "LOOPBACK"},
    {IFF_BROADCAST, "BROADCAST"},
    {IFF_POINTOPOINT, "POINTOPOINT"},
    {IFF_MULTICAST, "MULTICAST"},
    {IFF_NOARP, "NOARP"},
    {IFF_ALLMULTI, "ALLMULTI"},
    {IFF_PROMISC, "PROMISC"},
    {IFF_MASTER, "MASTER"},
    {IFF_SLAVE, "SLAVE"},
    {IFF_DEBUG, "DEBUG"},
    {IFF_DYNAMIC, "DYNAMIC"},
    {IFF_AUTOMEDIA, "AUTOMEDIA"},
    {IFF_PORTSEL, "PORTSEL"},
    {IFF_NOTRAILERS, "NOTRAILERS"},
    {IFF_UP, "UP"},
    {IFF_LOWER_UP, "LOWER_UP"},
    {IFF_DORMANT, "DORMANT"},
    {IFF_ECHO, "ECHO"},
  };
  int  n = 0;
  char names[20][16];

  if (flags & IFF_UP && !(flags & IFF_RUNNING)) snprintf(names[n++], sizeof(names[0]), "NO-CARRIER");
  flags &= ~IFF_RUNNING;
  for (size_t i = 0; i < sizeof(tab) / sizeof(tab[0]) && n < 20; i++) {
    if (flags & tab[i].bit) {
      snprintf(names[n++], sizeof(names[0]), "%s", tab[i].name);
      flags &= ~tab[i].bit;
    }
  }
  if (flags && n < 20) snprintf(names[n++], sizeof(names[0]), "%x", flags);
  if (mdown && n < 20) snprintf(names[n++], sizeof(names[0]), "M-DOWN");

  fputc('<', f);
  for (int i = 0; i < n; i++) fprintf(f, "%s%s", i ? "," : "", names[i]);
  fputc('>', f);
}

static const char *oper_state_name(int state) {
  static const char *const tab[] = {
    "UNKNOWN",
    "NOTPRESENT",
    "DOWN",
    "LOWERLAYERDOWN",
    "TESTING",
    "DORMANT",
    "UP",
  };
  if (state < 0) return "UNKNOWN";
  if ((size_t)state >= sizeof(tab) / sizeof(tab[0])) return NULL;
  return tab[state];
}

static const char *hw_type_name(int type) {
  switch (type) {
  case ARPHRD_ETHER:
    return "ether";
  case ARPHRD_LOOPBACK:
    return "loopback";
  case ARPHRD_NONE:
    return "none";
  case ARPHRD_IEEE80211:
    return "ieee80211";
  default:
    return NULL;
  }
}

// header line up to and including "qlen N"; @peer/M-DOWN resolved from all
static void
print_link_head(const struct rtnl_link_info *li, const struct link_list *all, int show_mode, int show_queue, FILE *f) {
  char disp[2 * IF_NAMESIZE + 2];
  int  mdown = 0;

  disp[0] = '\0';
  if (li->link_if) {
    const struct rtnl_link_info *pl = link_find(all, li->link_if);
    if (pl) {
      snprintf(disp, sizeof(disp), "@%s", pl->name);
      mdown = !(pl->flags & IFF_UP);
    }
  }
  fprintf(f, "%d: %s%s: ", li->index, li->name, disp);
  print_if_flags(f, li->flags, mdown);
  fprintf(f, " mtu %d", li->mtu);
  if (show_queue && li->qdisc[0]) fprintf(f, " qdisc %s", li->qdisc);
  if (show_queue && li->master_if) {
    const struct rtnl_link_info *m = link_find(all, li->master_if);
    if (m) fprintf(f, " master %s", m->name);
  }
  fprintf(f, " state %s", oper_state_name(li->operstate));
  if (show_mode && li->linkmode >= 0) fprintf(f, " mode %s", li->linkmode == 1 ? "DORMANT" : "DEFAULT");
  if (show_queue) {
    if (li->group)
      fprintf(f, " group %u", li->group);
    else
      fprintf(f, " group default");
  }
  fprintf(f, " qlen %u", li->txq_len);
}

static void print_link_addr_line(const struct rtnl_link_info *li, FILE *f) {
  const char *sep = " brd ";

  if (li->flags & IFF_POINTOPOINT) sep = " peer ";
  fprintf(f, "    link/%s %s", hw_type_name(li->type) ? hw_type_name(li->type) : "unknown", li->hwaddr);
  if (li->broadcast[0]) fprintf(f, "%s%s", sep, li->broadcast);
}

// one interface: header + link line
static void print_link_full(const struct rtnl_link_info *li, const struct link_list *all) {
  print_link_head(li, all, 1, 1, stdout);
  if (opt_oneline) {
    fputc('\\', stdout);
    print_link_addr_line(li, stdout);
    fputc('\n', stdout);
  } else {
    fputc('\n', stdout);
    print_link_addr_line(li, stdout);
    fputc('\n', stdout);
  }
}

static int ip_link_show(int argc, const char **argv) {
  struct link_list all  = {NULL, 0, 0};
  const char      *dev  = NULL;
  unsigned int     want = 0;
  int              rc   = 0;

  while (argc > 0) {
    if (!strcmp(argv[0], "dev")) {
      if (argc < 2) return usage_err("link show dev");
      dev = argv[1];
      argc -= 2;
      argv += 2;
    } else {
      return usage_err("link show");
    }
  }
  if (dev) {
    want = if_nametoindex(dev);
    if (!want) return fail_op(dev);
  }
  if (rtnl_links_query(cb_link, &all) != 0) {
    rc = fail_op("link show");
    free(all.arr);
    return rc;
  }
  for (int i = 0; i < all.n; i++) {
    if (want && all.arr[i].index != (int)want) continue;
    print_link_full(&all.arr[i], &all);
  }
  free(all.arr);
  return rc;
}

static int ip_link_set(int argc, const char **argv) {
  const char *dev;
  int         changed = 0;

  if (argc > 0 && !strcmp(argv[0], "dev")) {
    argc--;
    argv++;
  }
  if (argc < 2) return usage_err("link set dev IF <change>");
  dev = argv[0];
  argc--;
  argv++;

  while (argc > 0) {
    if (!strcmp(argv[0], "up")) {
      if (rtnl_link_up(dev) != 0) return fail_op("link set up");
    } else if (!strcmp(argv[0], "down")) {
      if (rtnl_link_down(dev) != 0) return fail_op("link set down");
    } else if (!strcmp(argv[0], "mtu")) {
      char         *end;
      unsigned long v;
      if (argc < 2) return usage_err("link set mtu N");
      v = strtoul(argv[1], &end, 0);
      if (end == argv[1] || *end || v > 0x7fffffff) return usage_err("link set mtu N");
      if (rtnl_link_set_mtu(dev, (int)v) != 0) return fail_op("link set mtu");
      argc--;
      argv++;
    } else if (!strcmp(argv[0], "address")) {
      if (argc < 2) return usage_err("link set address AA");
      if (rtnl_link_set_hwaddr(dev, argv[1]) != 0) return fail_op("link set address");
      argc--;
      argv++;
    } else if (!strcmp(argv[0], "name")) {
      if (argc < 2) return usage_err("link set name NEW");
      if (rtnl_link_set_name(dev, argv[1]) != 0) return fail_op("link set name");
      argc--;
      argv++;
    } else {
      fprintf(stderr, "ip: link set: unsupported change \"%s\"\n", argv[0]);
      return 2;
    }
    changed = 1;
    argc--;
    argv++;
  }
  if (!changed) return usage_err("link set: no change given");
  return 0;
}

static int ip_link(int argc, const char **argv) {
  if (argc < 1) return ip_link_show(0, NULL);
  if (!strcmp(argv[0], "show") || !strcmp(argv[0], "list")) return ip_link_show(argc - 1, argv + 1);
  if (!strcmp(argv[0], "set")) return ip_link_set(argc - 1, argv + 1);
  if (!strcmp(argv[0], "add") || !strcmp(argv[0], "del") || !strcmp(argv[0], "delete")) {
    fprintf(stderr, "ip: link %s: not supported\n", argv[0]);
    return 1;
  }
  fprintf(stderr, "ip: link: unknown command \"%s\"\n", argv[0]);
  return 2;
}

// --- addr ---

// field order per iproute2 print_addrinfo
static void print_addr(const struct rtnl_addr_rec *r, const char *dev) {
  const char *fam = r->family == AF_INET ? "inet" : r->family == AF_INET6 ? "inet6" : NULL;
  char        ns[16], vl[24], pl[24];

  if (!fam) return;
  if (opt_oneline) printf("%u: %s", r->ifindex, dev ? dev : "?");
  printf("    %s %s", fam, r->local);
  if (r->peer[0]) printf(" peer %s", r->peer);
  printf("/%d ", r->prefixlen);
  if (r->broadcast[0]) printf("brd %s ", r->broadcast);
  name_or_num(ns, sizeof(ns), scope_name(r->scope), r->scope);
  printf("scope %s ", ns);

  // ifa flags in iproute2 table order
  if (r->flags & IFA_F_SECONDARY) printf("%s ", r->family == AF_INET6 ? "temporary" : "secondary");
  if (r->flags & IFA_F_NODAD) printf("nodad ");
  if (r->flags & IFA_F_OPTIMISTIC) printf("optimistic ");
  if (r->flags & IFA_F_DADFAILED) printf("dadfailed ");
  if (r->flags & IFA_F_HOMEADDRESS) printf("home ");
  if (r->flags & IFA_F_DEPRECATED) printf("deprecated ");
  if (r->flags & IFA_F_TENTATIVE) printf("tentative ");
  if (!(r->flags & IFA_F_PERMANENT)) printf("dynamic ");
  if (r->flags & IFA_F_MANAGETEMPADDR) printf("mngtmpaddr ");
  if (r->flags & IFA_F_NOPREFIXROUTE) printf("noprefixroute ");
  if (r->flags & IFA_F_MCAUTOJOIN) printf("autojoin ");
  if (r->flags & IFA_F_STABLE_PRIVACY) printf("stable-privacy ");

  if (r->proto > 0) {
    name_or_num(ns, sizeof(ns), addr_proto_name(r->proto), r->proto);
    printf("proto %s ", ns);
  }
  if (r->label[0]) printf("%s", r->label);

  if (r->has_cache) {
    printf("%s", opt_oneline ? "\\" : "\n");
    if (r->valid_lft == 0xffffffffu)
      snprintf(vl, sizeof(vl), "forever");
    else
      snprintf(vl, sizeof(vl), "%usec", r->valid_lft);
    if (r->preferred_lft == 0xffffffffu)
      snprintf(pl, sizeof(pl), "forever");
    else
      snprintf(pl, sizeof(pl), "%usec", r->preferred_lft);
    printf("       valid_lft %s preferred_lft %s\n", vl, pl);
  } else {
    fputc('\n', stdout);
  }
}

static int ip_addr_show(int argc, const char **argv) {
  struct link_list links = {NULL, 0, 0};
  struct addr_list addrs = {NULL, 0, 0};
  const char      *dev   = NULL;
  unsigned int     want  = 0;
  int              rc    = 0;

  while (argc > 0) {
    if (!strcmp(argv[0], "dev")) {
      if (argc < 2) return usage_err("addr show dev");
      dev = argv[1];
      argc -= 2;
      argv += 2;
    } else {
      return usage_err("addr show");
    }
  }
  if (dev) {
    want = if_nametoindex(dev);
    if (!want) return fail_op(dev);
  }
  if (rtnl_links_query(cb_link, &links) != 0 || rtnl_addr_dump(opt_family, cb_addr, &addrs) != 0) {
    rc = fail_op("addr show");
    goto out;
  }
  for (int i = 0; i < links.n; i++) {
    const struct rtnl_link_info *li    = &links.arr[i];
    int                          shown = 0;
    int                          brief;

    if (want && li->index != (int)want) continue;
    for (int j = 0; j < addrs.n; j++) {
      if (addrs.arr[j].ifindex == (unsigned int)li->index) shown++;
    }
    // unpinned family lists every link (iproute2 keeps net-less links);
    // a pinned family shows only links with a matching address, or the dev
    if (opt_family != AF_UNSPEC && !shown && !want) continue;
    if (!opt_oneline) {
      // the kernel trims link attributes only for AF_INET6 dumps; iproute2's
      // pinned -6 addr header lacks qdisc/group/master
      brief = opt_family == AF_INET6 && !want;
      print_link_head(li, &links, 0, !brief, stdout);
      fputc('\n', stdout);
      // iproute2 prints the link/... line only with no family filter
      if (opt_family == AF_UNSPEC) {
        print_link_addr_line(li, stdout);
        fputc('\n', stdout);
      }
    }
    for (int j = 0; j < addrs.n; j++) {
      if (addrs.arr[j].ifindex == (unsigned int)li->index) print_addr(&addrs.arr[j], li->name);
    }
  }
out:
  free(links.arr);
  free(addrs.arr);
  return rc;
}

static int ip_addr_modify(int del, int argc, const char **argv) {
  const char *ifname = NULL, *label = NULL, *cidr = NULL;
  int         scope = -1;
  int         lf;

  if (argc < 2) return usage_err(del ? "addr del IFADDR dev IF" : "addr add IFADDR dev IF");
  cidr = argv[0];
  lf   = lit_family(cidr);
  if (!lf || (!del && !strchr(cidr, '/')))
    return usage_err(del ? "addr del IFADDR dev IF" : "addr add IFADDR/len dev IF");
  if (opt_family != AF_UNSPEC && opt_family != lf) return usage_err("address family mismatch");
  argc--;
  argv++;
  while (argc > 0) {
    if (!strcmp(argv[0], "dev")) {
      if (argc < 2) return usage_err("addr: dev needs an argument");
      ifname = argv[1];
      argc -= 2;
      argv += 2;
    } else if (!del && !strcmp(argv[0], "label")) {
      if (argc < 2) return usage_err("addr: label needs an argument");
      label = argv[1];
      argc -= 2;
      argv += 2;
    } else if (!del && !strcmp(argv[0], "scope")) {
      if (argc < 2) return usage_err("addr: scope needs an argument");
      if (scope_val(argv[1], &scope) != 0) return usage_err("addr scope");
      argc -= 2;
      argv += 2;
    } else {
      return usage_err(del ? "addr del" : "addr add");
    }
  }
  if (!ifname) return usage_err("dev is required");
  if (del) {
    if (rtnl_addr_del_ex(ifname, cidr) != 0) return fail_op("addr del");
  } else {
    if (rtnl_addr_add_ex(ifname, cidr, label, scope) != 0) return fail_op("addr add");
  }
  return 0;
}

static int ip_addr_flush(int argc, const char **argv) {
  const char *ifname = NULL;

  while (argc > 0) {
    if (!strcmp(argv[0], "dev")) {
      if (argc < 2) return usage_err("addr flush: dev needs an argument");
      ifname = argv[1];
      argc -= 2;
      argv += 2;
    } else {
      return usage_err("addr flush");
    }
  }
  if (!ifname) return usage_err("addr flush requires dev");
  if (rtnl_addr_flush(ifname) < 0) return fail_op("addr flush");
  return 0;
}

static int ip_addr(int argc, const char **argv) {
  if (argc < 1) return ip_addr_show(0, NULL);
  if (!strcmp(argv[0], "add")) return ip_addr_modify(0, argc - 1, argv + 1);
  if (!strcmp(argv[0], "del") || !strcmp(argv[0], "delete")) return ip_addr_modify(1, argc - 1, argv + 1);
  if (!strcmp(argv[0], "show") || !strcmp(argv[0], "list")) return ip_addr_show(argc - 1, argv + 1);
  if (!strcmp(argv[0], "flush")) return ip_addr_flush(argc - 1, argv + 1);
  fprintf(stderr, "ip: addr: unknown command \"%s\"\n", argv[0]);
  return 2;
}

// --- route ---

// one route, iproute2 print_route field order for the v4/v6 unicast subset
static void print_route(const struct rtnl_route_rec *r) {
  char        ns[16];
  const char *name;

  if (r->type && r->type != RTN_UNICAST) {
    name = rtn_type_name(r->type);
    printf("%s ", name ? name : (snprintf(ns, sizeof(ns), "%d", r->type), ns));
  }
  if (r->dst[0] && r->dst_len != (r->family == AF_INET ? 32 : 128))
    printf("%s/%d ", r->dst, r->dst_len);
  else if (r->dst[0])
    printf("%s ", r->dst);
  else
    printf("default ");

  if (r->from[0])
    printf("from %s ", r->from);
  else if (r->src_len)
    printf("from 0/%d ", r->src_len);
  if (r->gateway[0]) printf("via %s ", r->gateway);
  if (r->oif) {
    char ifn[IF_NAMESIZE];
    if (if_indextoname(r->oif, ifn)) printf("dev %s ", ifn);
  }
  if (r->proto && r->proto != RTPROT_BOOT) {
    name = route_proto_name(r->proto);
    printf("proto %s ", name ? name : (snprintf(ns, sizeof(ns), "%d", r->proto), ns));
  }
  if (r->scope != RT_SCOPE_UNIVERSE) {
    name = route_scope_name(r->scope);
    printf("scope %s ", name ? name : (snprintf(ns, sizeof(ns), "%d", r->scope), ns));
  }
  if (r->prefsrc[0]) printf("src %s ", r->prefsrc);
  if (r->metric >= 0) printf("metric %d ", r->metric);
  if (r->flags & RTNH_F_DEAD) printf("dead ");
  if (r->flags & RTNH_F_ONLINK) printf("onlink ");
  if (r->flags & RTNH_F_PERVASIVE) printf("pervasive ");
  if (r->flags & RTNH_F_OFFLOAD) printf("offload ");
  if (r->flags & RTNH_F_TRAP) printf("trap ");
  if (r->flags & RTNH_F_LINKDOWN) printf("linkdown ");
  if (r->flags & RTNH_F_UNRESOLVED) printf("unresolved ");
  if (r->uid >= 0) printf("uid %d ", r->uid);
  if (r->family == AF_INET && (r->flags & RTM_F_CLONED)) {
    printf("%s    cache ", opt_oneline ? "\\" : "\n");
  }
  for (int i = 0; i < r->nh_n; i++) {
    printf("%s\tnexthop ", opt_oneline ? "\\" : "\n");
    if (r->nh[i].gateway[0]) printf("via %s ", r->nh[i].gateway);
    if (r->nh[i].oif) {
      char ifn[IF_NAMESIZE];
      if (if_indextoname(r->nh[i].oif, ifn)) printf("dev %s ", ifn);
    }
    printf("weight %u ", r->nh[i].weight);
    if (r->nh[i].onlink) printf("onlink ");
  }
  if (r->pref >= 0) {
    static const char *const prefs[] = {"medium", "high", "low"}; /* RFC 4191 codes */
    const char              *pn      = (size_t)r->pref < sizeof(prefs) / sizeof(prefs[0]) ? prefs[r->pref] : NULL;
    printf("pref %s", pn ? pn : (snprintf(ns, sizeof(ns), "%d", r->pref), ns));
  }
  fputc('\n', stdout);
}

static int show_route_cb(const struct rtnl_route_rec *r, void *ud) {
  (void)ud;
  print_route(r);
  return 0;
}

static int table_val(const char *arg, unsigned int *out) {
  char         *end;
  unsigned long v;
  if (!strcmp(arg, "main")) {
    *out = RT_TABLE_MAIN;
    return 0;
  }
  if (!strcmp(arg, "local")) {
    *out = RT_TABLE_LOCAL;
    return 0;
  }
  if (!strcmp(arg, "default")) {
    *out = RT_TABLE_DEFAULT;
    return 0;
  }
  v = strtoul(arg, &end, 0);
  if (end == arg || *end) return -1;
  *out = (unsigned int)v;
  return 0;
}

// literal family of a destination, honoring -4/-6; "default" has no literal
static int dest_family(const char *text) {
  int lf = lit_family(text);
  if (opt_family != AF_UNSPEC) return opt_family;
  if (lf) return lf;
  return strcmp(text, "default") ? AF_UNSPEC : AF_INET;
}

// a literal, if any, must agree with the selected family
static int fam_ok(int family, const char *lit) {
  int lf = lit_family(lit);
  return !lf || lf == family;
}

static int ip_route_show(int argc, const char **argv) {
  unsigned int table  = RT_TABLE_MAIN;
  int          family = opt_family == AF_UNSPEC ? AF_INET : opt_family;

  while (argc > 0) {
    if (!strcmp(argv[0], "table")) {
      if (argc < 2) return usage_err("route show: table needs an argument");
      if (table_val(argv[1], &table) != 0) return usage_err("route table");
      argc -= 2;
      argv += 2;
    } else if (!strcmp(argv[0], "root") || !strcmp(argv[0], "cache") || !strcmp(argv[0], "cloned")) {
      return usage_err("route show filter");
    } else {
      return usage_err("route show");
    }
  }
  if (rtnl_route_dump(family, table, show_route_cb, NULL) != 0) return fail_op("route show");
  return 0;
}

static int ip_route_get(int argc, const char **argv) {
  const char *dst = NULL, *from = NULL;
  int         family = opt_family;

  if (argc < 1) return usage_err("route get DEST [from SRC]");
  dst = argv[0];
  argc--;
  argv++;
  while (argc > 0) {
    if (!strcmp(argv[0], "from")) {
      if (argc < 2) return usage_err("route get: from needs an argument");
      from = argv[1];
      argc -= 2;
      argv += 2;
    } else {
      return usage_err("route get");
    }
  }
  if (!strcmp(dst, "default")) {
    if (family == AF_UNSPEC) family = AF_INET;
    dst = family == AF_INET6 ? "::" : "0.0.0.0";
  } else if (!lit_family(dst)) {
    return usage_err("route get DEST");
  }
  if (from && !lit_family(from)) return usage_err("route get from SRC");
  if (rtnl_route_get(family, dst, from, show_route_cb, NULL) != 0) return fail_op("route get");
  return 0;
}

// how: 0 add, 1 replace, 2 change, 3 del
static int ip_route_modify(int how, int argc, const char **argv) {
  struct rtnl_route_req req;
  int                   cmd   = how == 3 ? RTM_DELROUTE : RTM_NEWROUTE;
  int                   flags = 0;
  int                   t;
  int                   table_set = 0;
  const char           *what;

  memset(&req, 0, sizeof(req));
  req.family  = opt_family;
  req.table   = RT_TABLE_MAIN;
  req.dst_len = -1;
  req.metric  = -1;
  req.type    = RTN_UNICAST;

  if (how == 0)
    flags = NLM_F_CREATE | NLM_F_EXCL;
  else if (how == 1)
    flags = NLM_F_CREATE | NLM_F_REPLACE;
  else if (how == 2)
    flags = NLM_F_REPLACE;
  what = how == 0 ? "route add" : how == 1 ? "route replace" : how == 2 ? "route change" : "route del";

  if (argc < 1) return usage_err("route command needs a destination");
  if (rtn_type_val(argv[0], &t) == 0) {
    req.type = t;
    argc--;
    argv++;
  }
  if (argc < 1) return usage_err("route command needs a destination");
  req.dst = argv[0];
  argc--;
  argv++;
  while (argc > 0) {
    char *end;
    if (!strcmp(argv[0], "via")) {
      if (argc < 2) return usage_err("route: via needs an argument");
      req.via = argv[1];
      argc -= 2;
      argv += 2;
    } else if (!strcmp(argv[0], "dev")) {
      if (argc < 2) return usage_err("route: dev needs an argument");
      req.dev = argv[1];
      argc -= 2;
      argv += 2;
    } else if (!strcmp(argv[0], "src")) {
      if (argc < 2) return usage_err("route: src needs an argument");
      req.src = argv[1];
      argc -= 2;
      argv += 2;
    } else if (!strcmp(argv[0], "metric")) {
      unsigned long v;
      if (argc < 2) return usage_err("route: metric needs an argument");
      v = strtoul(argv[1], &end, 0);
      if (end == argv[1] || *end) return usage_err("route metric");
      req.metric = (int)v;
      argc -= 2;
      argv += 2;
    } else if (!strcmp(argv[0], "table")) {
      if (argc < 2) return usage_err("route: table needs an argument");
      if (table_val(argv[1], &req.table) != 0) return usage_err("route table");
      table_set = 1;
      argc -= 2;
      argv += 2;
    } else {
      return usage_err(what);
    }
  }
  if (req.family == AF_UNSPEC) {
    int lf = dest_family(req.dst);
    if (!lf && req.via) lf = lit_family(req.via);
    if (!lf) return usage_err("route destination");
    req.family = lf;
  }
  // local-ish types live in table local unless the caller named one
  if (!table_set &&
      (req.type == RTN_LOCAL || req.type == RTN_BROADCAST || req.type == RTN_NAT || req.type == RTN_ANYCAST))
    req.table = RT_TABLE_LOCAL;
  if ((req.dst && !fam_ok(req.family, req.dst)) || (req.via && !fam_ok(req.family, req.via)) ||
      (req.src && !fam_ok(req.family, req.src)))
    return usage_err("address family mismatch");
  if (rtnl_route_modify(cmd, flags, &req) != 0) return fail_op(what);
  return 0;
}

static int ip_route(int argc, const char **argv) {
  if (argc < 1) return ip_route_show(0, NULL);
  if (!strcmp(argv[0], "add")) return ip_route_modify(0, argc - 1, argv + 1);
  if (!strcmp(argv[0], "del") || !strcmp(argv[0], "delete")) return ip_route_modify(3, argc - 1, argv + 1);
  if (!strcmp(argv[0], "replace")) return ip_route_modify(1, argc - 1, argv + 1);
  if (!strcmp(argv[0], "change")) return ip_route_modify(2, argc - 1, argv + 1);
  if (!strcmp(argv[0], "show") || !strcmp(argv[0], "list")) return ip_route_show(argc - 1, argv + 1);
  if (!strcmp(argv[0], "get")) return ip_route_get(argc - 1, argv + 1);
  fprintf(stderr, "ip: route: unknown command \"%s\"\n", argv[0]);
  return 2;
}

// --- neigh ---

static void print_neigh(const struct rtnl_neigh_rec *r) {
  char ifn[IF_NAMESIZE];

  printf("%s ", r->dst);
  if (r->ifindex && if_indextoname(r->ifindex, ifn)) printf("dev %s ", ifn);
  if (r->lladdr[0]) printf("lladdr %s ", r->lladdr);
  if (r->flags & NTF_PROXY) printf("proxy ");
  if (r->state) {
    const char *sep = "";
    for (int bit = NUD_INCOMPLETE; bit <= NUD_PERMANENT; bit <<= 1) {
      if (r->state & bit) {
        const char *n = nud_name(bit);
        if (n) {
          printf("%s%s", sep, n);
          sep = "/";
        }
      }
    }
    printf(" ");
  }
  printf("\n");
}

static int show_neigh_cb(const struct rtnl_neigh_rec *r, void *ud) {
  (void)ud;
  // iproute2 show hides NOARP-only and state-less entries (proxy excepted)
  if (!(r->state & ~NUD_NOARP) && !(r->flags & NTF_PROXY)) return 0;
  print_neigh(r);
  return 0;
}

static int ip_neigh_show(int argc, const char **argv) {
  const char *dev = NULL;

  while (argc > 0) {
    if (!strcmp(argv[0], "dev")) {
      if (argc < 2) return usage_err("neigh show: dev needs an argument");
      dev = argv[1];
      argc -= 2;
      argv += 2;
    } else {
      return usage_err("neigh show");
    }
  }
  if (rtnl_neigh_dump(opt_family, dev, show_neigh_cb, NULL) != 0) return fail_op("neigh show");
  return 0;
}

static int ip_neigh_modify(int del, int replace, int argc, const char **argv) {
  const char *dst, *dev = NULL, *lladdr = NULL;
  int         state = del ? 0 : NUD_PERMANENT;

  if (argc < 1) return usage_err("neigh command needs an address");
  dst = argv[0];
  argc--;
  argv++;
  while (argc > 0) {
    if (!strcmp(argv[0], "dev")) {
      if (argc < 2) return usage_err("neigh: dev needs an argument");
      dev = argv[1];
      argc -= 2;
      argv += 2;
    } else if (!strcmp(argv[0], "lladdr")) {
      if (argc < 2) return usage_err("neigh: lladdr needs an argument");
      lladdr = argv[1];
      argc -= 2;
      argv += 2;
    } else if (!strcmp(argv[0], "state")) {
      int v;
      if (argc < 2 || nud_val(argv[1], &v) != 0) return usage_err("neigh state");
      state = v;
      argc -= 2;
      argv += 2;
    } else {
      return usage_err("neigh modify");
    }
  }
  if (!dev) return usage_err("dev is required");
  if (rtnl_neigh_modify(
        del ? RTM_DELNEIGH : RTM_NEWNEIGH,
        del ? 0 : (replace ? NLM_F_CREATE | NLM_F_REPLACE : NLM_F_CREATE | NLM_F_EXCL),
        dev,
        dst,
        lladdr,
        state
      ) != 0)
    return fail_op(del ? "neigh del" : "neigh add");
  return 0;
}

static int ip_neigh(int argc, const char **argv) {
  if (argc < 1) return ip_neigh_show(0, NULL);
  if (!strcmp(argv[0], "add")) return ip_neigh_modify(0, 0, argc - 1, argv + 1);
  if (!strcmp(argv[0], "replace")) return ip_neigh_modify(0, 1, argc - 1, argv + 1);
  if (!strcmp(argv[0], "del") || !strcmp(argv[0], "delete")) return ip_neigh_modify(1, 0, argc - 1, argv + 1);
  if (!strcmp(argv[0], "show") || !strcmp(argv[0], "list")) return ip_neigh_show(argc - 1, argv + 1);
  fprintf(stderr, "ip: neigh: unknown command \"%s\"\n", argv[0]);
  return 2;
}

// --- dispatch ---

static int main_ip(int argc, const char **argv) {
  const char *object;

  argc--;
  argv++;
  while (argc > 0 && argv[0][0] == '-' && argv[0][1] != '\0') {
    if (!strcmp(argv[0], "-o")) {
      opt_oneline = 1;
    } else if (!strcmp(argv[0], "-4")) {
      opt_family = AF_INET;
    } else if (!strcmp(argv[0], "-6")) {
      opt_family = AF_INET6;
    } else if (!strcmp(argv[0], "-f")) {
      if (argc < 2) return usage_err("-f needs an argument");
      if (!strcmp(argv[1], "inet"))
        opt_family = AF_INET;
      else if (!strcmp(argv[1], "inet6"))
        opt_family = AF_INET6;
      else if (!strcmp(argv[1], "link"))
        opt_family = AF_PACKET;
      else
        return usage_err("-f family");
      argc--;
      argv++;
    } else {
      fprintf(stderr, "ip: unsupported option \"%s\"\n", argv[0]);
      ip_usage(stderr);
      return 2;
    }
    argc--;
    argv++;
  }
  if (opt_family == AF_PACKET) opt_family = AF_UNSPEC;

  if (argc < 1) {
    ip_usage(stderr);
    return 2;
  }
  object = argv[0];
  argc--;
  argv++;

  if (!strcmp(object, "link")) return ip_link(argc, argv);
  if (!strcmp(object, "addr") || !strcmp(object, "address")) return ip_addr(argc, argv);
  if (!strcmp(object, "route")) return ip_route(argc, argv);
  if (!strcmp(object, "neigh") || !strcmp(object, "neighbor")) return ip_neigh(argc, argv);

  fprintf(stderr, "ip: unsupported object \"%s\"\n", object);
  return 1;
}

__attribute__((constructor)) static void register_ip(void) {
  cli_register("ip", main_ip);
}
