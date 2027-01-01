#define _GNU_SOURCE

#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include <arpa/inet.h>
#include <strings.h>

#include "rxi/log.h"

#include "../config/ifaces.h"
#include "../configure.h"
#include "filter.h"
#include "netlink.h"
#include "rtnl.h"

#define NL_BUFSZ (64 * 1024)

// VRF masters: ifindex -> table+name (count = VRF stanzas)
struct vrf_master {
  int      ifindex;
  uint32_t table;
  char     name[IF_NAMESIZE];
};

// member ifindex -> master ifindex (0 = none)
struct vrf_member {
  int ifindex;
  int master;
};

static struct vrf_master *vrf_masters;
static size_t             vrf_master_count;
static size_t             vrf_master_cap;
static struct vrf_member *vrf_members;
static size_t             vrf_member_count;
static size_t             vrf_member_cap;

// append one element; capacity doubles, no fixed cap
static void *arr_append(void **arr, size_t *count, size_t *capacity, size_t esz) {
  if (*count == *capacity) {
    size_t want  = *capacity ? *capacity * 2 : 16;
    void  *grown = realloc(*arr, want * esz);
    if (!grown) return NULL;
    *arr      = grown;
    *capacity = want;
  }
  return (char *)(*arr) + ((*count)++) * esz;
}

static uint32_t nl_seq = 0;

static void vrf_map_reset(void) {
  vrf_master_count = 0;
  vrf_member_count = 0;
}

static struct vrf_master *vrf_master_find(int ifindex) {
  for (size_t i = 0; i < vrf_master_count; i++) {
    if (vrf_masters[i].ifindex == ifindex) return &vrf_masters[i];
  }
  return NULL;
}

static void vrf_master_set(int ifindex, uint32_t table, const char *name) {
  struct vrf_master *master = vrf_master_find(ifindex);
  if (master) {
    master->table = table;
  } else {
    master = arr_append((void **)&vrf_masters, &vrf_master_count, &vrf_master_cap, sizeof(*master));
    if (!master) {
      log_warn("netlink: vrf master alloc failed, ignoring %s", name ? name : "?");
      return;
    }
    master->ifindex = ifindex;
    master->table   = table;
    master->name[0] = '\0';
  }
  if (name) {
    strncpy(master->name, name, sizeof(master->name) - 1);
    master->name[sizeof(master->name) - 1] = '\0';
  }
}

static void vrf_master_remove(int ifindex) {
  for (size_t i = 0; i < vrf_master_count; i++) {
    if (vrf_masters[i].ifindex == ifindex) {
      vrf_masters[i] = vrf_masters[--vrf_master_count];
      return;
    }
  }
}

static void vrf_member_set(int ifindex, int master) {
  for (size_t i = 0; i < vrf_member_count; i++) {
    if (vrf_members[i].ifindex == ifindex) {
      vrf_members[i].master = master;
      return;
    }
  }
  struct vrf_member *member = arr_append((void **)&vrf_members, &vrf_member_count, &vrf_member_cap, sizeof(*member));
  if (!member) {
    log_warn("netlink: vrf member alloc failed for ifindex %d", ifindex);
    return;
  }
  member->ifindex = ifindex;
  member->master  = master;
}

static void vrf_member_remove(int ifindex) {
  for (size_t i = 0; i < vrf_member_count; i++) {
    if (vrf_members[i].ifindex == ifindex) {
      vrf_members[i] = vrf_members[--vrf_member_count];
      return;
    }
  }
}

// owning table: master's, MAIN when unenslaved/unknown
static uint32_t vrf_table_of_iface(int ifindex) {
  size_t i;
  int    master = 0;
  for (i = 0; i < vrf_member_count; i++) {
    if (vrf_members[i].ifindex == ifindex) {
      master = vrf_members[i].master;
      break;
    }
  }
  if (!master) return RT_TABLE_MAIN;
  for (i = 0; i < vrf_master_count; i++) {
    if (vrf_masters[i].ifindex == master) return vrf_masters[i].table;
  }
  return RT_TABLE_MAIN;
}

// rtm_table 8-bit; >255 -> RTA_TABLE + RT_TABLE_COMPAT; ignoring aliases VRF onto MAIN
static uint32_t route_table_of(const struct rtmsg *rtm, struct rtattr **tb) {
  uint32_t table = rtm->rtm_table;
  if (table == RT_TABLE_COMPAT && tb[RTA_TABLE]) {
    memcpy(&table, RTA_DATA(tb[RTA_TABLE]), sizeof(table));
  }
  return table;
}

static void parse_rtattr(struct rtattr **tb, int max, struct rtattr *rta, int len) {
  memset(tb, 0, sizeof(struct rtattr *) * (max + 1));
  while (RTA_OK(rta, len)) {
    if (rta->rta_type <= max) tb[rta->rta_type] = rta;
    rta = RTA_NEXT(rta, len);
  }
}

// no NDMSG_RTA in UAPI; attrs follow fixed struct
static struct rtattr *ndmsg_rta(struct ndmsg *ndm) {
  return (struct rtattr *)(((char *)ndm) + NLMSG_ALIGN(sizeof(*ndm)));
}

// last-seen IFF_UP; changes only (dumps/repeats must not rerun procedures)
struct link_seen {
  char name[IF_NAMESIZE];
  int  up;
};

static struct link_seen *links_seen;
static size_t            links_seen_n;
static size_t            links_seen_cap;

// returns previous state, -1 unseen
static int link_seen_update(const char *name, int up) {
  for (size_t i = 0; i < links_seen_n; i++) {
    if (!strcmp(links_seen[i].name, name)) {
      int prev         = links_seen[i].up;
      links_seen[i].up = up;
      return prev;
    }
  }
  struct link_seen *seen = arr_append((void **)&links_seen, &links_seen_n, &links_seen_cap, sizeof(*seen));
  if (!seen) {
    log_warn("netlink: seen list alloc failed for %s", name);
    return -1;
  }
  snprintf(seen->name, IF_NAMESIZE, "%s", name);
  seen->up = up;
  return -1;
}

static void link_seen_drop(const char *name) {
  for (size_t i = 0; i < links_seen_n; i++) {
    if (!strcmp(links_seen[i].name, name)) {
      links_seen[i] = links_seen[--links_seen_n];
      return;
    }
  }
}

// apply pass: auto-class stanzas (ifup -a); VRF devices first (enslavement
// needs master)
int nl_apply_configured(void) {
  struct linkd_iface *cur;

  for (cur = ifaces_list(); cur; cur = cur->next) {
    if (!(cur->auto_flag & IFACE_AUTO)) continue;
    if (!iface_is_vrf(cur)) continue;
    log_info("apply: vrf %s table %d", cur->name, cur->vrf_table);
    rtnl_vrf_create(cur->name, (uint32_t)cur->vrf_table);
    rtnl_link_up(cur->name);
  }

  for (cur = ifaces_list(); cur; cur = cur->next) {
    if (!(cur->auto_flag & IFACE_AUTO)) continue;
    // already applied: skip
    if (iface_is_applied(cur->name)) continue;
    // absent and not device-owning: skip
    if (!if_nametoindex(cur->name) && !iface_owns_device(cur)) {
      log_warn("apply: %s absent, waiting for appearance", cur->name);
      continue;
    }
    iface_configure(cur->name);
  }
  return 0;
}

static int handle_link(struct nlmsghdr *nh) {
  struct ifinfomsg *ifi = NLMSG_DATA(nh);
  struct rtattr    *tb[IFLA_MAX + 1];
  char              ifname[IF_NAMESIZE] = "";
  uint32_t          mtu                 = 0;
  int               master              = 0;
  int               is_vrf              = 0;
  uint32_t          vrf_table           = 0;
  int               len;

  len = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof(*ifi)));
  if (len < 0) return 0;
  parse_rtattr(tb, IFLA_MAX, IFLA_RTA(ifi), len);

  if (!tb[IFLA_IFNAME]) return 0;
  strncpy(ifname, RTA_DATA(tb[IFLA_IFNAME]), sizeof(ifname) - 1);
  if (tb[IFLA_MTU]) memcpy(&mtu, RTA_DATA(tb[IFLA_MTU]), sizeof(mtu));
  if (tb[IFLA_MASTER]) memcpy(&master, RTA_DATA(tb[IFLA_MASTER]), sizeof(master));

  // kind "vrf": table id nested IFLA_INFO_DATA/IFLA_VRF_TABLE
  if (tb[IFLA_LINKINFO]) {
    struct rtattr *li[IFLA_INFO_MAX + 1];
    struct rtattr *rta   = RTA_DATA(tb[IFLA_LINKINFO]);
    int            lilen = (int)RTA_PAYLOAD(tb[IFLA_LINKINFO]);
    parse_rtattr(li, IFLA_INFO_MAX, rta, lilen);
    if (li[IFLA_INFO_KIND] && !strcmp(RTA_DATA(li[IFLA_INFO_KIND]), "vrf")) {
      is_vrf = 1;
      if (li[IFLA_INFO_DATA]) {
        struct rtattr *vd[IFLA_VRF_MAX + 1];
        struct rtattr *vrta = RTA_DATA(li[IFLA_INFO_DATA]);
        int            vlen = (int)RTA_PAYLOAD(li[IFLA_INFO_DATA]);
        parse_rtattr(vd, IFLA_VRF_MAX, vrta, vlen);
        if (vd[IFLA_VRF_TABLE]) {
          memcpy(&vrf_table, RTA_DATA(vd[IFLA_VRF_TABLE]), sizeof(vrf_table));
        }
      }
    }
  }

  if (nh->nlmsg_type == RTM_DELLINK) {
    vrf_member_remove(ifi->ifi_index);
    if (is_vrf || vrf_master_find(ifi->ifi_index)) {
      // untrack on removal; filter entries are table-keyed
      if (vrf_table) nl_filter_untrack(vrf_table);
      vrf_master_remove(ifi->ifi_index);
      log_info("netlink: vrf %s removed", ifname);
    }
    link_seen_drop(ifname);
    iface_applied_clear(ifname);
    return 0;
  }

  int up, prev;

  vrf_member_set(ifi->ifi_index, master);
  if (is_vrf && vrf_table) {
    vrf_master_set(ifi->ifi_index, vrf_table, ifname);
    if (nl_filter_mgmt_name(ifname)) {
      nl_filter_exclude(vrf_table);
      log_info("netlink: vrf %s table %u excluded (management)", ifname, vrf_table);
    } else {
      nl_filter_track(vrf_table);
      log_info("netlink: vrf %s table %u tracked", ifname, vrf_table);
    }
  }

  up = (ifi->ifi_flags & IFF_UP) ? 1 : 0;
  log_debug("netlink: link %s %s mtu %u", ifname, up ? "up" : "down", mtu);

  prev = link_seen_update(ifname, up);

  // dump replies: state only; procedures run on events
  if (nh->nlmsg_flags & NLM_F_MULTI) return 0;
  if (up && prev != 1) {
    // configure-on-UP: auto/hotplug classes only (ifup(8) --allow)
    char                renamed[IF_NAMESIZE];
    const char         *tname = configure_rename_apply(ifname, renamed, sizeof(renamed));
    struct linkd_iface *cfg   = tname ? ifaces_find(tname) : NULL;
    if (cfg && cfg->auto_flag && !iface_is_applied(tname)) iface_configure(tname);
  } else if (!up && prev == 1) {
    if (!iface_consume_teardown(ifname)) iface_teardown(ifname);
  } else if (!up && prev == -1) {
    struct linkd_iface *cfg = ifaces_find(ifname);
    // hotplug class includes auto (ifup --allow=hotplug)
    if (cfg && (cfg->auto_flag & (IFACE_AUTO | IFACE_HOTPLUG))) {
      log_info("netlink: hotplug %s auto-flagged, bringing up", ifname);
      rtnl_link_up(ifname);
    }
  }
  return 0;
}

// IFA_LOCAL on p-t-p v4, else IFA_ADDRESS
static int handle_addr(struct nlmsghdr *nh) {
  struct ifaddrmsg *ifa = NLMSG_DATA(nh);
  struct rtattr    *tb[IFA_MAX + 1];
  char              ifname[IF_NAMESIZE] = "";
  uint32_t          table;
  int               len;
  int               del;

  len = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof(*ifa)));
  if (len < 0) return 0;
  parse_rtattr(tb, IFA_MAX, IFA_RTA(ifa), len);

  if (ifa->ifa_family != AF_INET && ifa->ifa_family != AF_INET6) return 0;
  if (!tb[IFA_LOCAL] && !tb[IFA_ADDRESS]) return 0;
  if (!if_indextoname(ifa->ifa_index, ifname)) return 0;

  table = vrf_table_of_iface(ifa->ifa_index);
  if (!nl_table_allowed(table)) {
    log_debug("netlink: rif %s skipped (table %u not tracked)", ifname, table);
    return 0;
  }

  del = (nh->nlmsg_type == RTM_DELADDR);
  log_debug("netlink: rif %s %s table %u", ifname, del ? "del" : "add", table);
  return 0;
}

static int handle_neigh(struct nlmsghdr *nh) {
  struct ndmsg  *ndm = NLMSG_DATA(nh);
  struct rtattr *tb[NDA_MAX + 1];
  char           ifname[IF_NAMESIZE] = "";
  uint32_t       table;
  int            len;
  int            del;

  len = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm)));
  if (len < 0) return 0;
  parse_rtattr(tb, NDA_MAX, ndmsg_rta(ndm), len);

  if (ndm->ndm_family != AF_INET && ndm->ndm_family != AF_INET6) return 0;
  del = (nh->nlmsg_type == RTM_DELNEIGH);
  if (!del && (ndm->ndm_state & (NUD_FAILED | NUD_INCOMPLETE))) del = 1;
  if (!tb[NDA_DST]) return 0;
  if (!if_indextoname(ndm->ndm_ifindex, ifname)) return 0;

  table = vrf_table_of_iface(ndm->ndm_ifindex);
  if (!nl_table_allowed(table)) {
    log_debug("netlink: neigh %s skipped (table %u not tracked)", ifname, table);
    return 0;
  }

  log_debug("netlink: neigh %s %s table %u", ifname, del ? "del" : "add", table);
  return 0;
}

static int handle_route(struct nlmsghdr *nh) {
  struct rtmsg  *rtm = NLMSG_DATA(nh);
  struct rtattr *tb[RTA_MAX + 1];
  uint32_t       table;
  int            len;
  int            del;

  len = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof(*rtm)));
  if (len < 0) return 0;
  parse_rtattr(tb, RTA_MAX, RTM_RTA(rtm), len);

  table = route_table_of(rtm, tb);
  if (!nl_route_allowed(rtm->rtm_family, rtm->rtm_type, rtm->rtm_scope, table)) {
    return 0;
  }

  del = (nh->nlmsg_type == RTM_DELROUTE);
  log_debug("netlink: route %s table %u", del ? "del" : "add", table);
  return 0;
}

static int handle_nlmsg(struct nlmsghdr *nh) {
  switch (nh->nlmsg_type) {
  case RTM_NEWLINK:
  case RTM_DELLINK:
    return handle_link(nh);
  case RTM_NEWADDR:
  case RTM_DELADDR:
    return handle_addr(nh);
  case RTM_NEWNEIGH:
  case RTM_DELNEIGH:
    return handle_neigh(nh);
  case RTM_NEWROUTE:
  case RTM_DELROUTE:
    return handle_route(nh);
  default:
    return 0;
  }
}

// 2 MB target; SO_RCVBUFFORCE needs CAP_NET_ADMIN, plain SO_RCVBUF clamps to rmem_max
static void nl_rcvbuf_grow(int fd) {
  int want = 2 * 1024 * 1024;

  if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &want, sizeof(want)) != 0) {
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &want, sizeof(want));
  }
}

int nl_open(void) {
  struct sockaddr_nl addr;
  int                fd;
  int                sndbuf = 256 * 1024;

  fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
  if (fd < 0) {
    log_error("netlink: socket failed: %s", strerror(errno));
    return -1;
  }
  nl_rcvbuf_grow(fd);
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

  memset(&addr, 0, sizeof(addr));
  addr.nl_family = AF_NETLINK;
  // RTMGRP_* bitmasks, RTNLGRP_* numbers
  addr.nl_groups =
    RTMGRP_LINK | RTMGRP_NEIGH | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    log_error("netlink: bind failed: %s", strerror(errno));
    close(fd);
    return -1;
  }
  return fd;
}

// one GET*+DUMP, replies via handle_nlmsg; mirror-socket FIFO keeps queued
// events ordered before dump replies
int nl_dump(int fd, uint16_t type, int family) {
  struct {
    struct nlmsghdr nh;
    struct rtgenmsg gen;
  } req;
  char buf[NL_BUFSZ];
  int  done = 0;
  int  rc   = 0;

  memset(&req, 0, sizeof(req));
  req.nh.nlmsg_len     = NLMSG_LENGTH(sizeof(req.gen));
  req.nh.nlmsg_type    = type;
  req.nh.nlmsg_flags   = NLM_F_DUMP | NLM_F_REQUEST;
  req.nh.nlmsg_seq     = ++nl_seq;
  req.nh.nlmsg_pid     = 0;
  req.gen.rtgen_family = (uint8_t)family;

  if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
    log_error("netlink: dump send %u failed: %s", type, strerror(errno));
    return -1;
  }

  while (!done) {
    struct pollfd    pfd = {.fd = fd, .events = POLLIN};
    struct nlmsghdr *h;
    int              len;
    int              pr = poll(&pfd, 1, 5000);
    if (pr <= 0) {
      log_error("netlink: dump recv %u timed out", type);
      return -1;
    }
    len = recv(fd, buf, sizeof(buf), 0);
    if (len < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
      log_error("netlink: dump recv %u failed: %s", type, strerror(errno));
      // ENOBUFS: the kernel abandoned the dump; a fresh dump can succeed (rtnetlink(7))
      return errno == ENOBUFS ? 1 : -1;
    }
    h = (struct nlmsghdr *)buf;
    while (NLMSG_OK(h, len)) {
      if (h->nlmsg_seq && h->nlmsg_seq != nl_seq) goto next;
      if (h->nlmsg_type == NLMSG_DONE) {
        done = 1;
        break;
      }
      if (h->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *err = NLMSG_DATA(h);
        if (err->error) {
          log_error("netlink: dump %u error: %s", type, strerror(-err->error));
          rc   = err->error == -ENOBUFS ? 1 : -1;
          done = 1;
          break;
        }
        goto next;
      }
      handle_nlmsg(h);
    next:
      h = NLMSG_NEXT(h, len);
    }
  }
  return rc;
}

// one dump, restarted on ENOBUFS (kernel abandoned the dump, rtnetlink(7));
// 300+ interface dumps outrun unprivileged receive buffers
static int nl_dump_retry(int fd, uint16_t type, int family) {
  for (int attempt = 0; attempt < 3; attempt++) {
    int rc = nl_dump(fd, type, family);
    if (rc != 1) return rc;
    log_warn("netlink: dump %u ENOBUFS, restarting (%d)", type, attempt + 2);
  }
  return -1;
}

// VRF map first (route tables resolve against it), then links/addrs/neigh/routes
int nl_resync(int fd) {
  int fails = 0;

  nl_filter_reset();
  vrf_map_reset();

  if (nl_dump_retry(fd, RTM_GETLINK, AF_UNSPEC) != 0) fails++;
  if (nl_dump_retry(fd, RTM_GETADDR, AF_INET) != 0) fails++;
  if (nl_dump_retry(fd, RTM_GETADDR, AF_INET6) != 0) fails++;
  if (nl_dump_retry(fd, RTM_GETNEIGH, AF_INET) != 0) fails++;
  if (nl_dump_retry(fd, RTM_GETNEIGH, AF_INET6) != 0) fails++;
  if (nl_dump_retry(fd, RTM_GETROUTE, AF_INET) != 0) fails++;
  if (nl_dump_retry(fd, RTM_GETROUTE, AF_INET6) != 0) fails++;

  if (fails) {
    log_warn("netlink: resync finished with %d failures", fails);
    return -1;
  }
  log_info("netlink: resync complete");
  return 0;
}

// 1=resynced inside, 0=drained, -1=fatal
int nl_events_drain(int fd) {
  static char buf[NL_BUFSZ];
  int         resynced = 0;

  for (;;) {
    struct nlmsghdr   *h;
    struct iovec       iov = {.iov_base = buf, .iov_len = sizeof(buf)};
    struct msghdr      msg;
    struct sockaddr_nl nladdr;
    ssize_t            len;

    memset(&msg, 0, sizeof(msg));
    msg.msg_name    = &nladdr;
    msg.msg_namelen = sizeof(nladdr);
    msg.msg_iov     = &iov;
    msg.msg_iovlen  = 1;

    len = recvmsg(fd, &msg, 0);
    if (len < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
      if (errno == ENOBUFS) {
        log_warn("netlink: ENOBUFS, resyncing");
        if (nl_resync(fd) != 0) {
          log_warn("netlink: ENOBUFS resync failed, retrying once");
          nl_resync(fd);
        }
        resynced = 1;
        break;
      }
      log_error("netlink: recvmsg failed: %s", strerror(errno));
      return -1;
    }
    if (len == 0) break;
    if (msg.msg_flags & MSG_TRUNC) {
      log_warn("netlink: message truncated, resyncing");
      if (nl_resync(fd) != 0) nl_resync(fd);
      resynced = 1;
      break;
    }

    h = (struct nlmsghdr *)buf;
    while (NLMSG_OK(h, (int)len)) {
      if (h->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *e = NLMSG_DATA(h);
        if (e->error == -ENOBUFS) {
          log_warn("netlink: ENOBUFS via NLMSG_ERROR, resyncing");
          if (nl_resync(fd) != 0) nl_resync(fd);
          resynced = 1;
        } else if (e->error) {
          log_error("netlink: NLMSG_ERROR: %s", strerror(-e->error));
        }
      } else if (h->nlmsg_type != NLMSG_DONE) {
        handle_nlmsg(h);
      }
      h = NLMSG_NEXT(h, len);
    }
    if ((size_t)len < sizeof(buf)) break;
  }
  return resynced;
}
