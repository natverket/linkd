#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <linux/rtnetlink.h>

#include "rxi/log.h"

#include "filter.h"

// tracked/excluded tables: count = VRF tables, grown on demand, no fixed cap
static uint32_t *tracked;
static size_t    tracked_n;
static size_t    tracked_cap;
static uint32_t *excluded;
static size_t    excluded_n;
static size_t    excluded_cap;

static int u32_push(uint32_t **arr, size_t *count, size_t *capacity, uint32_t val) {
  if (*count == *capacity) {
    size_t    want  = *capacity ? *capacity * 2 : 16;
    uint32_t *grown = realloc(*arr, want * sizeof(*grown));
    if (!grown) return -1;
    *arr      = grown;
    *capacity = want;
  }
  (*arr)[(*count)++] = val;
  return 0;
}

static long find_u32(const uint32_t *arr, size_t count, uint32_t val) {
  for (size_t i = 0; i < count; i++) {
    if (arr[i] == val) return (long)i;
  }
  return -1;
}

void nl_filter_reset(void) {
  tracked_n  = 0;
  excluded_n = 0;
  u32_push(&tracked, &tracked_n, &tracked_cap, RT_TABLE_MAIN);
}

void nl_filter_track(uint32_t table) {
  if (table == RT_TABLE_LOCAL) return;
  if (find_u32(tracked, tracked_n, table) >= 0) return;
  if (u32_push(&tracked, &tracked_n, &tracked_cap, table) != 0)
    log_warn("filter: tracked table alloc failed for %u", table);
}

void nl_filter_untrack(uint32_t table) {
  long idx;
  if (table == RT_TABLE_MAIN) return;
  idx = find_u32(tracked, tracked_n, table);
  if (idx < 0) return;
  tracked[idx] = tracked[--tracked_n];
}

void nl_filter_exclude(uint32_t table) {
  if (find_u32(excluded, excluded_n, table) >= 0) return;
  if (u32_push(&excluded, &excluded_n, &excluded_cap, table) != 0)
    log_warn("filter: excluded table alloc failed for %u", table);
}

bool nl_filter_mgmt_name(const char *ifname) {
  if (!ifname) return false;
  if (!strcmp(ifname, "mgmt")) return true;
  if (!strcmp(ifname, "mgmt0")) return true;
  return false;
}

bool nl_table_allowed(uint32_t table) {
  if (table == RT_TABLE_LOCAL) return false;
  if (find_u32(excluded, excluded_n, table) >= 0) return false;
  return find_u32(tracked, tracked_n, table) >= 0;
}

bool nl_route_allowed(int family, uint8_t type, uint8_t scope, uint32_t table) {
  if (family != AF_INET && family != AF_INET6) return false;
  if (type != RTN_UNICAST) return false;
  if (scope == RT_SCOPE_HOST) return false;
  return nl_table_allowed(table);
}
