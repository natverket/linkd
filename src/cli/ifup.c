#define _GNU_SOURCE

#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "netlink/rtnl.h"
#include "registry.h"

// Direct kernel client: sets IFF_UP and nothing else. The daemon configures
// the interface from the resulting mirror event.
static int main_ifup(int argc, const char **argv) {
  unsigned ifindex;

  if (argc != 2) {
    fprintf(stderr, "usage: ifup <interface>\n");
    return 1;
  }

  ifindex = if_nametoindex(argv[1]);
  if (!ifindex) {
    fprintf(stderr, "ifup: %s: %s\n", argv[1], strerror(errno));
    return 1;
  }

  if (rtnl_link_up(argv[1]) != 0) {
    fprintf(stderr, "ifup: %s: %s\n", argv[1], strerror(errno));
    return 1;
  }
  return 0;
}

__attribute__((constructor))
static void register_ifup(void) {
  cli_register("ifup", main_ifup);
}
