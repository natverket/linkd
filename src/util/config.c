#include <errno.h>
#include <glob.h>
#include <libgen.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "finwo/cnfparse.h"
#include "finwo/cnfparse_registry.h"

#include "config.h"

// bound = registered namespaces (code): linkd, interfaces
#define CFG_MAX_NS 8

struct cfg_ns {
  char                name[32];
  struct cnf_registry reg;
};

static struct cfg_ns ns_tab[CFG_MAX_NS];
static int           ns_count = 0;

static int cfg_errored = 0;

static void                  cfg_reg_add(struct cfg_ns *ns, const char *name, cnf_directive_fn fn, void *udata_reg);
static struct cnf_directive *cfg_handle_source(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse);

void cfg_error(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  fprintf(stderr, "config: ");
  vfprintf(stderr, fmt, ap);
  fprintf(stderr, "\n");
  va_end(ap);
  cfg_errored = 1;
  cnf_errno   = EINVAL;
}

int cfg_error_occurred(void) {
  return cfg_errored;
}
void cfg_error_reset(void) {
  cfg_errored = 0;
}

// budgets: corrupt input -> E2BIG, no unbounded allocation
static void cfg_budgets_set(void) {
  static int done = 0;
  if (done) return;
  done            = 1;
  cnf_max_argc    = 128;
  cnf_max_arg_len = 4096;
  cnf_max_octets  = 65536;
}

struct cfg_ns *cfg_ns_get(const char *name) {
  int i;
  cfg_budgets_set();
  for (i = 0; i < ns_count; i++) {
    if (!strcmp(ns_tab[i].name, name)) return &ns_tab[i];
  }
  if (ns_count >= CFG_MAX_NS) {
    fprintf(stderr, "config: namespace table full, dropping `%s`\n", name);
    return NULL;
  }
  snprintf(ns_tab[ns_count].name, sizeof(ns_tab[ns_count].name), "%s", name);
  struct cfg_ns *ns = &ns_tab[ns_count++];
  cnf_registry_init(&ns->reg);
  // source handlers per namespace; udata_reg=1 -> run-parts filter
  cfg_reg_add(ns, "source", cfg_handle_source, NULL);
  cfg_reg_add(ns, "source-directory", cfg_handle_source, (void *)(uintptr_t)1);
  return ns;
}

static void cfg_reg_add(struct cfg_ns *ns, const char *name, cnf_directive_fn fn, void *udata_reg) {
  cnf_registry_register(&ns->reg, name, fn, udata_reg);
  if (cnf_errno)
    fprintf(stderr, "config: registering `%s` failed: %s\n", name, cnf_errmsg ? cnf_errmsg : strerror(cnf_errno));
}

void cfg_register_directive(struct cfg_ns *ns, const char *name, cnf_directive_fn fn) {
  if (!ns) return;
  cfg_reg_add(ns, name, fn, NULL);
}

// interfaces(5) run-parts names; excludes dotted names incl. foo.cnf
static int name_is_runparts(const char *name) {
  const char *p;
  if (!name || !*name) return 0;
  for (p = name; *p; p++) {
    if (*p >= 'a' && *p <= 'z') continue;
    if (*p >= 'A' && *p <= 'Z') continue;
    if (*p >= '0' && *p <= '9') continue;
    if (*p == '_' || *p == '-') continue;
    return 0;
  }
  return 1;
}

// udata_parse: cfg_parse context
struct cfg_parse_ctx {
  struct cfg_ns *ns;
  const char    *wd;
  void          *user;
};

// dir before the first magic char; ENOENT there = absent include directory
// glob(GLOB_ERR) aborts on an absent dir whatever errfunc returns
static int glob_dir_absent(const char *pat) {
  const char *magic = strpbrk(pat, "*?[");
  size_t      len   = magic ? (size_t)(magic - pat) : strlen(pat);
  const char *slash = NULL;
  const char *p;
  struct stat st;
  char       *dir;
  int         absent;

  for (p = pat; p < pat + len; p++)
    if (*p == '/') slash = p;
  if (!slash || slash == pat) return 0;

  dir = malloc((size_t)(slash - pat) + 1);
  if (!dir) return 0;
  memcpy(dir, pat, (size_t)(slash - pat));
  dir[slash - pat] = '\0';
  absent           = stat(dir, &st) != 0 && errno == ENOENT;
  free(dir);
  return absent;
}

// source: glob + recursive parse; source-directory (udata_reg=1):
// <dir>/* glob + run-parts filter, 1 arg
static struct cnf_directive *
cfg_handle_source(FILE *fd, struct cnf_directive *dir, void *udata_reg, void *udata_parse) {
  struct cfg_parse_ctx *ctx      = udata_parse;
  int                   runparts = (int)(uintptr_t)udata_reg;
  glob_t                globbuf;
  int                   globflags;
  int                   globrc;
  int                   i;

  (void)fd;

  // zeroed: gl_pathc must be defined even when the first glob() fails
  memset(&globbuf, 0, sizeof(globbuf));

  if (dir->argc == 0) {
    cfg_error("`%s` requires an argument", dir->name);
    return NULL;
  }

  if (runparts && dir->argc != 1) {
    cfg_error("`source-directory` directive accepts only 1 argument");
    return NULL;
  }

  globflags = GLOB_ERR;
  for (i = 0; i < (int)dir->argc; i++) {
    const char *arg    = dir->argv[i];
    const char *suffix = "";
    char       *strtmp;
    if (!arg[0]) {
      // guards arg[strlen(arg)-1] below
      cfg_error("`%s` argument is empty", dir->name);
      globfree(&globbuf);
      return NULL;
    }
    if (runparts) suffix = (arg[strlen(arg) - 1] == '/') ? "*" : "/*";
    if (arg[0] == '/') {
      strtmp = malloc(strlen(arg) + strlen(suffix) + 1);
      sprintf(strtmp, "%s%s", arg, suffix);
    } else if (ctx->wd) {
      // relative pattern anchored at wd
      strtmp = malloc(snprintf(NULL, 0, "%s/%s%s", ctx->wd, arg, suffix) + 1);
      sprintf(strtmp, "%s/%s%s", ctx->wd, arg, suffix);
    } else {
      // wd NULL: relative pattern used as-is
      strtmp = malloc(strlen(arg) + strlen(suffix) + 1);
      sprintf(strtmp, "%s%s", arg, suffix);
    }
    globrc = glob_dir_absent(strtmp) ? GLOB_NOMATCH : glob(strtmp, globflags, NULL, &globbuf);
    free(strtmp);
    // GLOB_NOMATCH: permitted empty pattern; other failures abort
    if (globrc != 0 && globrc != GLOB_NOMATCH) {
      cfg_error("`%s` globbing `%s` failed", dir->name, arg);
      globfree(&globbuf);
      return NULL;
    }
    globflags = GLOB_ERR | GLOB_APPEND;
  }

  for (i = 0; i < (int)globbuf.gl_pathc; i++) {
    const char *path = globbuf.gl_pathv[i];
    if (runparts) {
      char       *bcopy = strdup(path);
      const char *base  = basename(bcopy);
      int         ok    = name_is_runparts(base);
      if (!ok) {
        fprintf(stderr, "config: source-directory: skipping `%s` (not run-parts safe)\n", base);
      }
      free(bcopy);
      if (!ok) continue;
    }
    char *dname = strdup(path);
    dirname(dname);
    FILE *nfd = fopen(path, "r");
    if (!nfd) {
      cfg_error("Could not open config file for reading: %s", strerror(errno));
      free(dname);
      globfree(&globbuf);
      return NULL;
    }
    if (cfg_parse(ctx->ns, dname, nfd, ctx->user) < 0) {
      cfg_error("Error during reading configuration from %s", path);
      fclose(nfd);
      free(dname);
      globfree(&globbuf);
      return NULL;
    }
    fclose(nfd);
    free(dname);
  }
  globfree(&globbuf);
  return NULL;
}

int cfg_parse(struct cfg_ns *ns, const char *wd, FILE *fd, void *user) {
  struct cfg_parse_ctx  ctx;
  struct cnf_directive *dir;

  if (!ns) {
    fprintf(stderr, "config: NULL namespace\n");
    return CFG_RET_ERROR;
  }

  ctx.ns   = ns;
  ctx.wd   = wd;
  ctx.user = user;

  dir = cnf_registry_parse(&ns->reg, fd, &ctx);
  if (dir) {
    fprintf(stderr, "Unknown directive: %s\n", dir->name);
    cnf_directive_free(dir);
    return CFG_RET_ERROR;
  }
  if (cnf_errno) {
    // handler detail already on stderr via cfg_error
    if (!cfg_error_occurred()) fprintf(stderr, "config: %s\n", cnf_errmsg ? cnf_errmsg : strerror(cnf_errno));
    return CFG_RET_ERROR;
  }
  return CFG_RET_OK;
}
