#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/rtnetlink.h>

#include "netlink/rtnl.h"
#include "registry.h"

// BSD route(8) shaped tool over rtnl.c: the ifupdown grammar. Output is
// numeric only (no DNS), so -n is accepted and changes nothing.
// Exit codes: 0 ok, 1 operation failed (kernel errno named on stderr), 2 usage.

static int opt_family = AF_INET;
static int fam_forced;

static int route_usage(FILE *f) {
  fprintf(
    f,
    "usage: route [-n] [-4|-6|-A inet|inet6]\n"
    "       route add|del [-net|-host] DEST [netmask NM] [gw GW] [dev IF] [GATEWAY]\n"
    "       route get DEST\n"
  );
  return 2;
}

static int usage_err(const char *what) {
  fprintf(stderr, "route: %s\n", what);
  return route_usage(stderr);
}

static int fail_op(const char *ctx) {
  fprintf(stderr, "route: %s: %s\n", ctx, strerror(errno));
  return 1;
}

// AF_INET/AF_INET6 for a numeric literal (CIDR allowed), 0 otherwise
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

static int prefix_from_netmask(const char *nm, int family) {
  unsigned char bytes[16];
  int           i, bits = 0, gap = 0;

  if (family != AF_INET) return -1;
  if (inet_pton(AF_INET, nm, bytes) != 1) return -1;
  for (i = 0; i < 4; i++) {
    unsigned char b = bytes[i];
    while (b & 0x80) {
      if (gap) return -1;
      bits++;
      b = (unsigned char)(b << 1);
    }
    if (b) gap = 1;
  }
  return bits;
}

// classic v4 mask text for a prefix length
static void netmask_text(int prefixlen, char *out, size_t len) {
  uint32_t m = prefixlen <= 0 ? 0 : (prefixlen >= 32 ? 0xffffffffu : ~0u << (32 - prefixlen));
  m          = htonl(m);
  inet_ntop(AF_INET, &m, out, (socklen_t)len);
}

// -net on a bare IPv4 address uses the classful mask (old BSD behavior)
static int classful_prefix(const char *dst) {
  struct in_addr a4;
  unsigned int   b;

  if (inet_pton(AF_INET, dst, &a4) != 1) return -1;
  b = ntohl(a4.s_addr) >> 24;
  if (b < 128) return 8;
  if (b < 192) return 16;
  if (b < 224) return 24;
  return -1;
}

// fills req dst (plain address text) + dst_len + family; dstbuf backs req->dst
static int parse_dest(
  const char            *dest,
  int                    force_net,
  int                    force_host,
  const char            *netmask,
  struct rtnl_route_req *req,
  char                  *dstbuf,
  size_t                 dstbuf_len
) {
  const char *slash;
  int         fam;

  if (force_net && force_host) return -1;
  if (!strcmp(dest, "default")) {
    req->dst     = NULL;
    req->dst_len = 0;
    return 0;
  }
  fam = lit_family(dest);
  if (!fam) return -1;
  if (fam_forced && fam != opt_family) return -1;
  req->family = fam;

  slash = strchr(dest, '/');
  if (slash && netmask) return -1;
  if (slash) {
    unsigned long p;
    char         *end;
    size_t        n = (size_t)(slash - dest);
    if (n >= dstbuf_len) return -1;
    memcpy(dstbuf, dest, n);
    dstbuf[n] = '\0';
    p         = strtoul(slash + 1, &end, 10);
    if (end == slash + 1 || *end) return -1;
    if (p > (unsigned long)(fam == AF_INET ? 32 : 128)) return -1;
    req->dst_len = (int)p;
  } else if (force_host) {
    snprintf(dstbuf, dstbuf_len, "%s", dest);
    req->dst_len = fam == AF_INET ? 32 : 128;
  } else if (netmask) {
    int p = prefix_from_netmask(netmask, fam);
    if (p < 0) return -1;
    snprintf(dstbuf, dstbuf_len, "%s", dest);
    req->dst_len = p;
  } else if (force_net && fam == AF_INET) {
    snprintf(dstbuf, dstbuf_len, "%s", dest);
    req->dst_len = classful_prefix(dest);
    if (req->dst_len < 0) return -1;
  } else {
    snprintf(dstbuf, dstbuf_len, "%s", dest);
    req->dst_len = fam == AF_INET ? 32 : 128;
  }
  req->dst = dstbuf;
  return 0;
}

// --- table printing ---

struct route_list {
  struct rtnl_route_rec *arr;
  int                    n, cap;
};

static int cb_route(const struct rtnl_route_rec *r, void *ud) {
  struct route_list     *l = ud;
  struct rtnl_route_rec *d;

  if (l->n >= l->cap) {
    int   c     = l->cap ? l->cap * 2 : 64;
    void *grown = realloc(l->arr, sizeof(*d) * (size_t)c);
    if (!grown) return -1;
    l->arr = grown;
    l->cap = c;
  }
  d  = &l->arr[l->n++];
  *d = *r;
  return 0;
}

// FIB dumps leave rtm_flags zero (net-tools reads flags via ioctl/proc);
// synthesize the classic table characters from the route itself
static void v4_flags_text(const struct rtnl_route_rec *r, char *out, size_t len) {
  char  *p    = out;
  size_t used = 0;

  out[0] = '\0';
  // net-tools flags unreachable/prohibit as '!' but leaves blackhole as 'U'
  // (the kernel does not set RTF_REJECT for blackhole)
  if (r->type == RTN_UNREACHABLE || r->type == RTN_PROHIBIT) {
    if (len > 1) {
      p[0] = '!';
      p[1] = '\0';
    }
    return;
  }
  if (used < len) p[used++] = 'U'; // dumped FIB entries are installed
  if (r->gateway[0] && used < len) p[used++] = 'G';
  if (r->dst_len == 32 && used < len) p[used++] = 'H';
  if (used < len) p[used] = '\0';
}

// net-tools v6 chars: 'U' up, 'G' gateway, 'n' pinned (kernel-managed),
// leading '!' for reject-type routes
static void v6_flags_text(const struct rtnl_route_rec *r, char *out, size_t len) {
  char  *p      = out;
  size_t used   = 0;
  int    reject = r->type == RTN_UNREACHABLE || r->type == RTN_PROHIBIT || r->type == RTN_BLACKHOLE;

  out[0] = '\0';
  if (reject) {
    if (used < len) p[used++] = '!';
  } else {
    if (used < len) p[used++] = 'U';
  }
  if (r->gateway[0] && used < len) p[used++] = 'G';
  if ((reject || r->type == RTN_LOCAL) && used < len) p[used++] = 'n';
  if (used < len) p[used] = '\0';
}

static int print_table_v4(const struct route_list *rl) {
  char mask[16], fl[8], ifn[IF_NAMESIZE];

  fputs("Kernel IP routing table\n", stdout);
  fputs("Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n", stdout);
  for (int i = 0; i < rl->n; i++) {
    const struct rtnl_route_rec *r = &rl->arr[i];
    // net-tools flags unreachable/prohibit with RTF_REJECT and prints their
    // gateway, ref and iface as "-"; blackhole is not reject (stays U/*)
    int reject = r->type == RTN_UNREACHABLE || r->type == RTN_PROHIBIT;

    if (reject)
      snprintf(ifn, sizeof(ifn), "-");
    else if (!r->oif || !if_indextoname(r->oif, ifn))
      snprintf(ifn, sizeof(ifn), "*");
    v4_flags_text(r, fl, sizeof(fl));
    netmask_text(r->dst_len, mask, sizeof(mask));
    // net-tools data widths: metric 7, ref 9, use 2 (columns mismatch the
    // header; reproduced verbatim). Numeric mode: default prints 0.0.0.0.
    printf(
      "%-16s%-16s%-16s%-6s%-7d%-9s%-2d%s\n",
      r->dst[0] ? r->dst : "0.0.0.0",
      reject ? "-" : (r->gateway[0] ? r->gateway : "0.0.0.0"),
      mask,
      fl,
      r->metric >= 0 ? r->metric : 0,
      reject ? "-" : "0",
      0,
      ifn
    );
  }
  return 0;
}

static int print_table_v6(const struct route_list *rl) {
  char gw[80], fl[8], ifn[IF_NAMESIZE], dst[96];

  fputs("Kernel IPv6 routing table\n", stdout);
  fputs("Destination                    Next Hop                   Flag Met Ref  Use If\n", stdout);
  for (int i = 0; i < rl->n; i++) {
    const struct rtnl_route_rec *r = &rl->arr[i];

    if (!r->oif || !if_indextoname(r->oif, ifn)) snprintf(ifn, sizeof(ifn), "*");
    v6_flags_text(r, fl, sizeof(fl));
    snprintf(gw, sizeof(gw), "%s", r->gateway[0] ? r->gateway : "::");
    snprintf(dst, sizeof(dst), "%s/%d", r->dst[0] ? r->dst : "::", r->dst_len);
    printf("%-30s %-27s%-5s%-4d%-7d%-2d%s\n", dst, gw, fl, r->metric >= 0 ? r->metric : 0, 0, 0, ifn);
  }
  return 0;
}

static int route_show(void) {
  struct route_list rl = {NULL, 0, 0};
  int               rc;
  // net-tools renders the whole inet/inet6 tables from /proc: v4 covers the
  // main FIB; v6 also carries local/multicast entries, so dump all tables
  unsigned int table = opt_family == AF_INET6 ? 0 : RT_TABLE_MAIN;

  if (rtnl_route_dump(opt_family, table, cb_route, &rl) != 0) return fail_op("show");
  rc = opt_family == AF_INET6 ? print_table_v6(&rl) : print_table_v4(&rl);
  free(rl.arr);
  return rc;
}

// --- add / del / get ---

static int route_modify(int del, int argc, const char **argv) {
  struct rtnl_route_req req;
  char                  dstbuf[64];
  const char           *dest = NULL, *netmask = NULL, *b2 = NULL;
  int                   force_net = 0, force_host = 0, rc;
  const char           *gw = NULL, *dev = NULL;

  memset(&req, 0, sizeof(req));
  memset(dstbuf, 0, sizeof(dstbuf));
  req.family  = opt_family;
  req.table   = RT_TABLE_MAIN;
  req.dst_len = -1;
  req.metric  = -1;
  req.type    = RTN_UNICAST;

  while (argc > 0) {
    if (!strcmp(argv[0], "-net"))
      force_net = 1;
    else if (!strcmp(argv[0], "-host"))
      force_host = 1;
    else if (!strcmp(argv[0], "netmask")) {
      if (argc < 2) return usage_err("netmask needs an argument");
      netmask = argv[1];
      argc--;
      argv++;
    } else if (!strcmp(argv[0], "gw") || !strcmp(argv[0], "gateway")) {
      if (argc < 2) return usage_err("gw needs an argument");
      gw = argv[1];
      argc--;
      argv++;
    } else if (!strcmp(argv[0], "dev")) {
      if (argc < 2) return usage_err("dev needs an argument");
      dev = argv[1];
      argc--;
      argv++;
    } else if (!dest) {
      dest = argv[0];
    } else if (!b2) {
      b2 = argv[0];
    } else {
      return usage_err("too many arguments");
    }
    argc--;
    argv++;
  }
  if (!dest) return usage_err("a destination is required");
  if (!gw)
    gw = b2; // positional gateway, old BSD order
  else if (!dev)
    dev = b2;
  else if (b2)
    return usage_err("too many arguments");

  rc = parse_dest(dest, force_net, force_host, netmask, &req, dstbuf, sizeof(dstbuf));
  if (rc != 0) return usage_err("bad destination");
  if (gw && !lit_family(gw)) return usage_err("bad gateway");
  if (gw && req.dst == NULL) {
    // "default" takes its family from the gateway literal when unforced
    if (fam_forced) {
      if (lit_family(gw) != opt_family) return usage_err("gateway family");
    } else {
      req.family = lit_family(gw);
    }
  }
  req.via = gw;
  if (dev) req.dev = dev;
  if (del) {
    if (rtnl_route_modify(RTM_DELROUTE, 0, &req) != 0) return fail_op("del");
  } else {
    if (rtnl_route_modify(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &req) != 0) return fail_op("add");
  }
  return 0;
}

static int print_get_cb(const struct rtnl_route_rec *r, void *ud) {
  char ifn[IF_NAMESIZE];

  (void)ud;
  if (r->oif && if_indextoname(r->oif, ifn)) {
    printf("%s dev %s", r->dst[0] ? r->dst : "default", ifn);
    if (r->gateway[0]) printf(" gw %s", r->gateway);
    if (r->prefsrc[0]) printf(" src %s", r->prefsrc);
    printf(" cache\n");
  }
  return 0;
}

static int route_get(int argc, const char **argv) {
  const char *dest;
  int         fam = opt_family;

  if (argc < 1) return usage_err("route get needs a destination");
  dest = argv[0];
  if (strcmp(dest, "default")) {
    fam = lit_family(dest);
    if (!fam) return usage_err("bad destination");
  } else {
    dest = fam == AF_INET6 ? "::" : "0.0.0.0";
  }
  if (rtnl_route_get(fam, dest, NULL, print_get_cb, NULL) != 0) return fail_op("get");
  return 0;
}

static int main_route(int argc, const char **argv) {
  const char *verb;

  argc--;
  argv++;
  while (argc > 0 && argv[0][0] == '-' && argv[0][1] != '\0') {
    if (!strcmp(argv[0], "-n") || !strcmp(argv[0], "-N") || !strcmp(argv[0], "-v") || !strcmp(argv[0], "-e") ||
        !strcmp(argv[0], "-F") || !strcmp(argv[0], "-C")) {
      // numeric-only output is the norm here; the rest are display no-ops
    } else if (!strcmp(argv[0], "-4")) {
      opt_family = AF_INET;
      fam_forced = 1;
    } else if (!strcmp(argv[0], "-6")) {
      opt_family = AF_INET6;
      fam_forced = 1;
    } else if (!strcmp(argv[0], "-inet6") || !strcmp(argv[0], "--inet6")) {
      opt_family = AF_INET6;
      fam_forced = 1;
    } else if (!strcmp(argv[0], "-inet") || !strcmp(argv[0], "--inet")) {
      opt_family = AF_INET;
      fam_forced = 1;
    } else if (!strcmp(argv[0], "-A")) {
      if (argc < 2) return usage_err("-A needs an argument");
      if (!strcmp(argv[1], "inet"))
        opt_family = AF_INET;
      else if (!strcmp(argv[1], "inet6"))
        opt_family = AF_INET6;
      else
        return usage_err("-A family");
      fam_forced = 1;
      argc--;
      argv++;
    } else {
      return usage_err("unknown option");
    }
    argc--;
    argv++;
  }

  if (argc < 1) return route_show();
  verb = argv[0];
  argc--;
  argv++;
  if (!strcmp(verb, "add")) return route_modify(0, argc, argv);
  if (!strcmp(verb, "del") || !strcmp(verb, "delete")) return route_modify(1, argc, argv);
  if (!strcmp(verb, "get")) return route_get(argc, argv);
  fprintf(stderr, "route: unsupported command \"%s\"\n", verb);
  return 2;
}

__attribute__((constructor)) static void register_route(void) {
  cli_register("route", main_route);
}
