#ifndef __LINKD_NETLINK_H__
#define __LINKD_NETLINK_H__

#include <stdint.h>

// NETLINK_ROUTE mirror: dump + subscriptions, no libnl/libmnl.
// Link-state transitions run configure/teardown (src/configure.h);
// dump replies update state only.

int nl_open(void);                              // bound fd or -1
int nl_events_drain(int fd);                    // 1=resynced 0=drained -1=fatal
int nl_dump(int fd, uint16_t type, int family); // GET*+DUMP -> handle_nlmsg
int nl_resync(int fd);                          // filter_reset + dumps; -1 fail
int nl_apply_configured(void);                  // configure every `auto` iface

#endif // __LINKD_NETLINK_H__
