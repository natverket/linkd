#ifndef __LINKD_CONFIGURE_H__
#define __LINKD_CONFIGURE_H__

#include <stddef.h>

// Idempotent configure/teardown procedures; shared by events, apply, reload.

struct linkd_iface;

// rename step of the ifup path; NULL on rename failure (error logged)
const char *configure_rename_apply(const char *ifname, char *buf, size_t buflen);

// 0 done, 1 aborted (link down if present, not applied), 2 post-up hook failed
int  iface_configure(const char *ifname);
void iface_teardown(const char *ifname);
int  iface_is_applied(const char *ifname);
void iface_applied_set(const char *ifname);
void iface_applied_clear(const char *ifname);
void iface_teardown_mark(const char *ifname);
int  iface_consume_teardown(const char *ifname);
void iface_down_all(void);

// dropped stanza: teardown plus device removal; entry from the previous model
void iface_teardown_removed(struct linkd_iface *iface);

#endif // __LINKD_CONFIGURE_H__
