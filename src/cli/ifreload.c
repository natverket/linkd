#define _GNU_SOURCE

#include <stddef.h>

#include "cli/client.h"
#include "registry.h"

static int main_ifreload(int argc, const char **argv) {
  (void)argc;
  (void)argv;
  return linkd_call("reload", NULL);
}

__attribute__((constructor)) static void register_ifreload(void) {
  cli_register("ifreload", main_ifreload);
}
