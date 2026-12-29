#define _GNU_SOURCE
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "finwo/cnfparse.h"

#include "config/daemon.h"
#include "util/config.h"

static struct linkd_daemon_cfg cfg;
static int                     cfg_defaults_applied = 0;

// ---------------------------------------------------------------------------
// string-list helpers

static int list_append(char ***list, size_t *n, const char *val) {
  char **grown = realloc(*list, sizeof(char *) * (*n + 1));
  if (!grown) return -1;
  *list       = grown;
  (*list)[*n] = strdup(val);
  if (!(*list)[*n]) return -1;
  (*n)++;
  return 0;
}

static void list_free(char ***list, size_t *n) {
  for (size_t i = 0; i < *n; i++) free((*list)[i]);
  free(*list);
  *list = NULL;
  *n    = 0;
}

// Replace rather than append: a later config_iface overrides, not merges.
// Handed-in dir: registry-owned, never freed here.
static struct cnf_directive *take_list(struct cnf_directive *dir, char ***list, size_t *n) {
  if (dir->argc < 1) {
    cfg_error("%s needs at least one path or glob", dir->name);
    return NULL;
  }
  list_free(list, n);
  for (size_t i = 0; i < dir->argc; i++) {
    if (list_append(list, n, dir->argv[i]) != 0) {
      cfg_error("out of memory reading %s", dir->name);
      return NULL;
    }
  }
  return NULL;
}

// ---------------------------------------------------------------------------
// directives

static struct cnf_directive *h_config_iface(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse) {
  (void)fd;
  (void)udata_reg;
  (void)udata_parse;
  return take_list(dir, &cfg.iface, &cfg.iface_n);
}

// Not split on whitespace here: cnfparse already tokenised, so `dhcp_client
// udhcpc -f -i {{interface}}` arrives as four argv elements and no shell is
// ever involved in reassembling them.
static struct cnf_directive *h_dhcp_client(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse) {
  (void)fd;
  (void)udata_reg;
  (void)udata_parse;
  return take_list(dir, &cfg.dhcp_client, &cfg.dhcp_client_n);
}

// ---------------------------------------------------------------------------

void daemon_cfg_register(void) {
  struct cfg_ns *ns = cfg_ns_get("linkd");
  cfg_register_directive(ns, "config_iface", h_config_iface);
  cfg_register_directive(ns, "dhcp_client", h_dhcp_client);
}

// Per-field, so a config setting only `dhcp_client` still gets working paths.
static void apply_defaults(void) {
  if (cfg_defaults_applied) return;
  cfg_defaults_applied = 1;

  if (cfg.iface_n == 0) {
    list_append(&cfg.iface, &cfg.iface_n, "/etc/network/interfaces");
    list_append(&cfg.iface, &cfg.iface_n, "/etc/network/interfaces.d/*.cnf");
  }
}

// `source` expands the glob, so a directory with no drop-ins is not an error.
static int load_confdir(void) {
  static char stub[] = "source " LINKD_CONFIG_DIR "/*.cnf\n";

  FILE *fd = fmemopen(stub, sizeof(stub) - 1, "r");
  if (!fd) {
    perror("Could not open in-memory config");
    return CFG_RET_ERROR;
  }

  cfg_error_reset();
  int rc = cfg_parse(cfg_ns_get("linkd"), NULL, fd, NULL);
  fclose(fd);
  return rc;
}

int daemon_cfg_load(const char *path) {
  int explicit_path = path != NULL;
  if (!path) path = LINKD_CONFIG_PATH;

  if (access(path, R_OK) != 0) {
    int rc = CFG_RET_OK;
    if (!explicit_path) rc = load_confdir();
    apply_defaults();
    return rc;
  }

  FILE *fd = fopen(path, "r");
  if (!fd) {
    fprintf(stderr, "config: cannot open %s\n", path);
    return CFG_RET_ERROR;
  }

  // Relative `source` resolves against the config file's own directory.
  char *dup = strdup(path);
  char *wd  = dup ? dirname(dup) : NULL;

  cfg_error_reset();
  int rc = cfg_parse(cfg_ns_get("linkd"), wd, fd, NULL);
  fclose(fd);
  free(dup);

  if (rc != CFG_RET_OK) return rc;

  apply_defaults();
  return CFG_RET_OK;
}

int load_namespace(const char *ns_name, char **patterns, size_t n) {
  if (n == 0) return CFG_RET_OK;

  size_t len = strlen("source");
  for (size_t i = 0; i < n; i++) len += 1 + strlen(patterns[i]);
  len += 2; // newline + NUL

  char *stub = malloc(len);
  if (!stub) {
    fprintf(stderr, "config: out of memory building %s source list\n", ns_name);
    return CFG_RET_ERROR;
  }

  char *p = stub + sprintf(stub, "source");
  for (size_t i = 0; i < n; i++) p += sprintf(p, " %s", patterns[i]);
  *p++ = '\n';
  *p   = '\0';

  FILE *fd = fmemopen(stub, strlen(stub), "r");
  if (!fd) {
    perror("Could not open in-memory config");
    free(stub);
    return CFG_RET_ERROR;
  }

  // wd NULL: patterns come from linkd.cnf and are expected to be absolute.
  cfg_error_reset();
  int rc = cfg_parse(cfg_ns_get(ns_name), NULL, fd, NULL);
  if (rc < 0) {
    fprintf(stderr, "config: error reading %s configuration\n", ns_name);
  }

  fclose(fd);
  free(stub);
  return rc;
}

const struct linkd_daemon_cfg *daemon_cfg(void) {
  apply_defaults();
  return &cfg;
}

void daemon_cfg_free(void) {
  list_free(&cfg.iface, &cfg.iface_n);
  list_free(&cfg.dhcp_client, &cfg.dhcp_client_n);
  cfg_defaults_applied = 0;
}
