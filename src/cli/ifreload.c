#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>

#include "cli/client.h"
#include "registry.h"

// ifreload(8): -a accepted (the reload method is whole-config already);
// iface-scoped reload unsupported
static int main_ifreload(int argc, const char **argv) {
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-a") || !strcmp(argv[i], "--all")) continue;
    fprintf(stderr, "usage: ifreload [-a]\n");
    return 1;
  }
  return linkd_call("reload", NULL);
}

__attribute__((constructor)) static void register_ifreload(void) {
  cli_register("ifreload", main_ifreload);
}
