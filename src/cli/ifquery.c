#define _GNU_SOURCE

#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>

#include "netlink/rtnl.h"
#include "registry.h"

// Read-only kernel client. Prints link state as the kernel holds it.

static void print_flags(unsigned int flags) {
  static const struct { unsigned int bit; const char *name; } table[] = {
    { IFF_UP,        "up"        },
    { IFF_BROADCAST, "broadcast" },
    { IFF_DEBUG,     "debug"     },
    { IFF_LOOPBACK,  "loopback"  },
    { IFF_POINTOPOINT, "pointopoint" },
    { IFF_RUNNING,   "running"   },
    { IFF_NOARP,     "noarp"     },
    { IFF_PROMISC,   "promisc"   },
    { IFF_ALLMULTI,  "allmulti"  },
    { IFF_MASTER,    "master"    },
    { IFF_SLAVE,     "slave"     },
    { IFF_MULTICAST, "multicast" },
  };
  int first = 1;

  for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
    if (flags & table[i].bit) {
      printf("%s%s", first ? "" : "|", table[i].name);
      first = 0;
    }
  }
  if (first) printf("(none)");
  printf("\n");
}

static void print_info(const struct rtnl_link_info *i) {
  printf("iface %s\n", i->name);
  printf("  index %d\n", i->index);
  printf("  state %s\n", (i->flags & IFF_UP) ? "up" : "down");
  printf("  flags ");
  print_flags(i->flags);
  printf("  mtu %d\n", i->mtu);
  if (i->hwaddr[0]) printf("  hwaddr %s\n", i->hwaddr);
  for (int a = 0; a < i->addr_n; a++)
    printf("  address %s/%d\n", i->addrs[a].text, i->addrs[a].prefixlen);
  if (i->addr_truncated) printf("  addresses-truncated yes\n");
}

static int print_all(const struct rtnl_link_info *i, void *ud) {
  static int first = 1;
  (void)ud;
  if (!first) printf("\n");
  print_info(i);
  first = 0;
  return 0;
}

static int main_ifquery(int argc, const char **argv) {
  struct rtnl_link_info info;
  const char *name = NULL;
  int all = 0;

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-a") || !strcmp(argv[i], "--all")) {
      all = 1;
    } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
      printf("usage: ifquery [-a] <interface>\n");
      return 0;
    } else if (argv[i][0] == '-') {
      fprintf(stderr, "ifquery: unknown option: %s\n", argv[i]);
      return 1;
    } else if (name) {
      fprintf(stderr, "usage: ifquery [-a] <interface>\n");
      return 1;
    } else {
      name = argv[i];
    }
  }

  if (all) {
    if (rtnl_links_query(print_all, NULL) != 0) {
      fprintf(stderr, "ifquery: %s\n", strerror(errno));
      return 1;
    }
    return 0;
  }

  if (!name) {
    fprintf(stderr, "usage: ifquery [-a] <interface>\n");
    return 1;
  }
  if (rtnl_link_query(name, &info) != 0) {
    fprintf(stderr, "ifquery: %s: %s\n", name, strerror(errno));
    return 1;
  }
  print_info(&info);
  return 0;
}

__attribute__((constructor))
static void register_ifquery(void) {
  cli_register("ifquery", main_ifquery);
}
