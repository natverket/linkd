#ifndef __LINKD_UTIL_CONFIG_H__
#define __LINKD_UTIL_CONFIG_H__

#include <stdio.h>

#include "finwo/cnfparse.h"
#include "finwo/cnfparse_registry.h"

#define CFG_RET_ERROR -1
#define CFG_RET_OK     0

// config: stderr + errored + cnf_errno -> halts registry dispatch
// reject: cfg_error + NULL; handed-in dir never freed/returned by handler
void cfg_error(const char *fmt, ...);
int  cfg_error_occurred(void);
void cfg_error_reset(void);

struct cfg_ns;

// interned namespace, idempotent; cnfparse budgets on first call
struct cfg_ns *cfg_ns_get(const char *name);

void cfg_register_directive(struct cfg_ns *ns, const char *name, cnf_directive_fn fn);

// `wd` is the directory relative `source` patterns resolve against.
int cfg_parse(struct cfg_ns *ns, const char *wd, FILE *fd, void *user);

#endif // __LINKD_UTIL_CONFIG_H__
