#define _GNU_SOURCE

#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "cli/client.h"
#include "netlink/rtnl.h"
#include "registry.h"

#define IFDOWN_MAX 64

static void usage(void) {
  fprintf(stderr, "usage: ifdown [-a] <interface>...\n");
}

// ifdown(8): daemon-first intent; admin-state toggle only as fallback
static int main_ifdown(int argc, const char **argv) {
  const char *names[IFDOWN_MAX];
  int         all = 0, n = 0, rc = 0, i;

  for (i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-a") || !strcmp(argv[i], "--all"))
      all = 1;
    else if (argv[i][0] == '-' && argv[i][1] != '\0') {
      usage();
      return 1;
    } else if (n < IFDOWN_MAX)
      names[n++] = argv[i];
    else {
      fprintf(stderr, "ifdown: too many interfaces\n");
      return 1;
    }
  }
  if (!all && n == 0) {
    usage();
    return 1;
  }

  if (linkd_reachable()) {
    if (all) rc |= linkd_call("iface.down", "{\"all\":true}");
    for (i = 0; i < n; i++) {
      char params[80];
      snprintf(params, sizeof(params), "{\"iface\":\"%s\"}", names[i]);
      rc |= linkd_call("iface.down", params);
    }
    return rc;
  }

  if (all) {
    fprintf(stderr, "ifdown: -a needs linkd (the daemon owns the configuration)\n");
    return 1;
  }
  fprintf(stderr, "ifdown: linkd not reachable, setting admin state only\n");
  for (i = 0; i < n; i++) {
    if (rtnl_link_down(names[i]) != 0) {
      fprintf(stderr, "ifdown: %s: %s\n", names[i], strerror(errno));
      rc = 1;
    }
  }
  return rc;
}

__attribute__((constructor)) static void register_ifdown(void) {
  cli_register("ifdown", main_ifdown);
}
