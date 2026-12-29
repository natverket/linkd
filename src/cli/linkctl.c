#define _GNU_SOURCE

#include <stdio.h>

#include "cli/client.h"
#include "registry.h"

// linkctl <method> [params-json]
static int main_linkctl(int argc, const char **argv) {
  const char *params = NULL;

  if (argc < 2) {
    fprintf(stderr, "usage: %s <method> [params-json]\n", argv[0]);
    return 1;
  }
  if (argc >= 3) params = argv[2];

  return linkd_call(argv[1], params);
}

__attribute__((constructor)) static void register_linkctl(void) {
  cli_register("linkctl", main_linkctl);
}
