#ifndef __LINKD_CONFIGURE_H__
#define __LINKD_CONFIGURE_H__

// Idempotent configure/teardown procedures; shared by events, apply, reload.

void iface_configure(const char *ifname);
void iface_teardown(const char *ifname);

#endif // __LINKD_CONFIGURE_H__
