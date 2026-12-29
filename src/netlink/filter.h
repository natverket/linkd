#ifndef __LINKD_NETLINK_FILTER_H__
#define __LINKD_NETLINK_FILTER_H__

#include <stdbool.h>
#include <stdint.h>

// single policy point; event + dump share it
// policy: accept-all-except-LOCAL (route type) & tracked-table set

void nl_filter_reset(void);

// track/untrack on VRF master NEWLINK/DELLINK
void nl_filter_track(uint32_t table);
void nl_filter_untrack(uint32_t table);

// unconditional deny (mgmt VRF)
void nl_filter_exclude(uint32_t table);

// mgmt-VRF name heuristic; placeholder until config-driven
bool nl_filter_mgmt_name(const char *ifname);

bool nl_table_allowed(uint32_t table);
bool nl_route_allowed(int family, uint8_t type, uint8_t scope, uint32_t table);

#endif // __LINKD_NETLINK_FILTER_H__
