#ifndef __LINKD_CONFIGURE_H__
#define __LINKD_CONFIGURE_H__

// Idempotent configure/teardown procedures; shared by events, apply, reload.

struct linkd_iface;

void iface_configure(const char *ifname);
void iface_teardown(const char *ifname);

// dropped stanza: teardown plus device removal; entry from the previous model
void iface_teardown_removed(const struct linkd_iface *iface);

#endif // __LINKD_CONFIGURE_H__
