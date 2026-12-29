#define _GNU_SOURCE

#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "netlink/rtnl.h"
#include "registry.h"

// Direct kernel client: clears IFF_UP and nothing else. The daemon tears the
// interface down from the resulting mirror event.
static int main_ifdown(int argc, const char **argv) {
  unsigned ifindex;

  if (argc != 2) {
    fprintf(stderr, "usage: ifdown <interface>\n");
    return 1;
  }

  ifindex = if_nametoindex(argv[1]);
  if (!ifindex) {
    fprintf(stderr, "ifdown: %s: %s\n", argv[1], strerror(errno));
    return 1;
  }

  if (rtnl_link_down(argv[1]) != 0) {
    fprintf(stderr, "ifdown: %s: %s\n", argv[1], strerror(errno));
    return 1;
  }
  return 0;
}

__attribute__((constructor))
static void register_ifdown(void) {
  cli_register("ifdown", main_ifdown);
}
