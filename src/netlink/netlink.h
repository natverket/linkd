#ifndef __LINKD_NETLINK_H__
#define __LINKD_NETLINK_H__

#include <stdint.h>

// Raw NETLINK_ROUTE mirror. No libnl/libmnl dependency by design.
//
// Link-state transitions run the configure/teardown procedures for interfaces
// named in the config; dump replies update state only.

int nl_open(void);                                  // bound NETLINK_ROUTE fd, or -1
int nl_run(int fd, int resync_interval_s);          // poll loop; 0 on stop, -1 on fatal
void nl_request_stop(void);                         // async-signal-safe stop flag
int nl_dump(int fd, uint16_t type, int family);     // one GET*+DUMP, replies via handle_nlmsg
int nl_resync(int fd);                              // filter_reset + dumps; 0 ok, -1 fail
int nl_apply_configured(void);                      // configure every `auto` interface

#endif // __LINKD_NETLINK_H__
