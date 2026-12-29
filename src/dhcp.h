#ifndef __LINKD_DHCP_H__
#define __LINKD_DHCP_H__

#include "finwo/sched-sem.h"

// Spawns `dhcp_client`, {{interface}} substituted per argv element (no shell).
// The client applies the lease; linkd only supervises.

int dhcp_start(const char *ifname);       // idempotent; -1 -> ifup fails
void dhcp_stop(const char *ifname);
void dhcp_stop_all(void);
void dhcp_reap(void);                     // non-blocking; dead client logged

struct sched_sem *dhcp_sem(void);         // SIGCHLD wake

#endif // __LINKD_DHCP_H__
