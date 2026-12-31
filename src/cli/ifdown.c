#define _GNU_SOURCE

#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "cli/client.h"
#include "netlink/rtnl.h"
#include "registry.h"

static void usage(void) {
  fprintf(stderr, "usage: ifdown [-a] <interface>...\n");
}

static int is_flag(const char *arg) {
  return !strcmp(arg, "-a") || !strcmp(arg, "--all");
}

// ifdown(8): daemon-first intent; admin-state toggle only as fallback
static int main_ifdown(int argc, const char **argv) {
  int all = 0, rc = 0, names = 0, i;

  for (i = 1; i < argc; i++) {
    if (is_flag(argv[i]))
      all = 1;
    else if (argv[i][0] == '-' && argv[i][1] != '\0') {
      usage();
      return 1;
    } else
      names++;
  }
  if (!all && names == 0) {
    usage();
    return 1;
  }

  if (linkd_reachable()) {
    if (all) rc |= linkd_call("iface.down", "{\"all\":true}");
    for (i = 1; i < argc; i++) {
      char params[80];
      if (is_flag(argv[i])) continue;
      snprintf(params, sizeof(params), "{\"iface\":\"%s\"}", argv[i]);
      rc |= linkd_call("iface.down", params);
    }
    return rc;
  }

  if (all) {
    fprintf(stderr, "ifdown: -a needs linkd (the daemon owns the configuration)\n");
    return 1;
  }
  fprintf(stderr, "ifdown: linkd not reachable, setting admin state only\n");
  for (i = 1; i < argc; i++) {
    if (is_flag(argv[i])) continue;
    if (rtnl_link_down(argv[i]) != 0) {
      fprintf(stderr, "ifdown: %s: %s\n", argv[i], strerror(errno));
      rc = 1;
    }
  }
  return rc;
}

__attribute__((constructor)) static void register_ifdown(void) {
  cli_register("ifdown", main_ifdown);
}
