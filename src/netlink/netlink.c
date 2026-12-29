#define _GNU_SOURCE

#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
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
#include "../ctl.h"
#include "filter.h"
#include "netlink.h"
#include "rtnl.h"
#include "../dhcp.h"

#define NL_BUFSZ (64 * 1024)

// VRF masters: master ifindex -> table id + name. Single digits expected.
struct vrf_master {
  int ifindex;
  uint32_t table;
  char name[IF_NAMESIZE];
};

// Member enslavement: member ifindex -> master ifindex (0 = none).
struct vrf_member {
  int ifindex;
  int master;
};

#define VRF_MAX_MASTERS 64
#define VRF_MAX_MEMBERS 256

static struct vrf_master vrf_masters[VRF_MAX_MASTERS];
static int vrf_master_count = 0;
static struct vrf_member vrf_members[VRF_MAX_MEMBERS];
static int vrf_member_count = 0;

static volatile sig_atomic_t nl_stop = 0;
static uint32_t nl_seq = 0;

void nl_request_stop(void) {
  nl_stop = 1;
}

static void vrf_map_reset(void) {
  vrf_master_count = 0;
  vrf_member_count = 0;
}

static struct vrf_master *vrf_master_find(int ifindex) {
  int i;
  for (i = 0; i < vrf_master_count; i++) {
    if (vrf_masters[i].ifindex == ifindex) return &vrf_masters[i];
  }
  return NULL;
}

static void vrf_master_set(int ifindex, uint32_t table, const char *name) {
  struct vrf_master *m = vrf_master_find(ifindex);
  if (m) {
    m->table = table;
  } else {
    if (vrf_master_count >= VRF_MAX_MASTERS) {
      log_warn("netlink: vrf master table full, ignoring %s", name ? name : "?");
      return;
    }
    m = &vrf_masters[vrf_master_count++];
    m->ifindex = ifindex;
    m->table = table;
  }
  if (name) {
    strncpy(m->name, name, sizeof(m->name) - 1);
    m->name[sizeof(m->name) - 1] = '\0';
  }
}

static void vrf_master_remove(int ifindex) {
  int i;
  for (i = 0; i < vrf_master_count; i++) {
    if (vrf_masters[i].ifindex == ifindex) {
      vrf_masters[i] = vrf_masters[--vrf_master_count];
      return;
    }
  }
}

static void vrf_member_set(int ifindex, int master) {
  int i;
  for (i = 0; i < vrf_member_count; i++) {
    if (vrf_members[i].ifindex == ifindex) {
      vrf_members[i].master = master;
      return;
    }
  }
  if (vrf_member_count >= VRF_MAX_MEMBERS) return;
  vrf_members[vrf_member_count].ifindex = ifindex;
  vrf_members[vrf_member_count].master = master;
  vrf_member_count++;
}

static void vrf_member_remove(int ifindex) {
  int i;
  for (i = 0; i < vrf_member_count; i++) {
    if (vrf_members[i].ifindex == ifindex) {
      vrf_members[i] = vrf_members[--vrf_member_count];
      return;
    }
  }
}

// Table owning an interface: master's table, or MAIN when unenslaved/unknown.
static uint32_t vrf_table_of_iface(int ifindex) {
  int i;
  int master = 0;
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

// rtm_table is 8-bit; ids >255 arrive via RTA_TABLE with rtm_table set to
// RT_TABLE_COMPAT. Missing that aliases VRF tables onto MAIN.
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

// No NDMSG_RTA helper in the UAPI headers; attrs follow the fixed struct.
static struct rtattr *ndmsg_rta(struct ndmsg *ndm) {
  return (struct rtattr *)(((char *)ndm) + NLMSG_ALIGN(sizeof(*ndm)));
}

// Last-seen IFF_UP per name. Act on changes only; dumps and unchanged
// re-notifications must not re-run procedures.
struct link_seen {
  char name[IF_NAMESIZE];
  int  up;
};

#define LINK_SEEN_MAX 256
static struct link_seen links_seen[LINK_SEEN_MAX];
static int links_seen_n = 0;

// Stores the new state; returns the previous one, or -1 if unseen.
static int link_seen_update(const char *name, int up) {
  int i;
  for (i = 0; i < links_seen_n; i++) {
    if (!strcmp(links_seen[i].name, name)) {
      int prev = links_seen[i].up;
      links_seen[i].up = up;
      return prev;
    }
  }
  if (links_seen_n < LINK_SEEN_MAX) {
    snprintf(links_seen[links_seen_n].name, IF_NAMESIZE, "%s", name);
    links_seen[links_seen_n].up = up;
    links_seen_n++;
  }
  return -1;
}

static void link_seen_drop(const char *name) {
  int i;
  for (i = 0; i < links_seen_n; i++) {
    if (!strcmp(links_seen[i].name, name)) {
      links_seen[i] = links_seen[--links_seen_n];
      return;
    }
  }
}

static int run_hook(const char *cmd) {
  if (!cmd || !*cmd) return 0;
  log_info("configure: hook: %s", cmd);
  if (system(cmd) != 0) {
    log_warn("configure: hook `%s` failed", cmd);
    return -1;
  }
  return 0;
}

// Configure procedure for one interface. Idempotent. Failed steps are logged
// by rtnl_* and skipped; a failing hook stops the procedure for this interface.
static void iface_configure(const char *ifname) {
  struct linkd_iface *iface = ifaces_find(ifname);
  if (!iface) return;

  if (iface->pre_up && run_hook(iface->pre_up) != 0) return;

  if (iface->vlan_id >= 0) {
    const char *raw = iface->vlan_raw_device;
    char tmp[IF_NAMESIZE];
    if (!raw) {
      char *dot = strrchr(iface->name, '.');
      if (dot) {
        size_t len = (size_t)(dot - iface->name);
        if (len < sizeof(tmp)) {
          memcpy(tmp, iface->name, len);
          tmp[len] = '\0';
          raw = tmp;
        }
      }
    }
    if (raw) {
      log_info("configure: %s vlan %d on %s", ifname, iface->vlan_id, raw);
      rtnl_vlan_create(ifname, raw, iface->vlan_id);
    }
  }

  if (iface_is_vrf(iface)) {
    log_info("configure: %s vrf table %d", ifname, iface->vrf_table);
    rtnl_vrf_create(ifname, (uint32_t)iface->vrf_table);
  }

  if (iface_is_bridge(iface)) {
    log_info("configure: %s bridge (ports %s)", ifname,
             iface->bridge_ports ? iface->bridge_ports : "(none)");
    rtnl_bridge_create(ifname);
    if (iface->bridge_stp) {
      bool on = !strcasecmp(iface->bridge_stp, "on") || !strcasecmp(iface->bridge_stp, "yes");
      rtnl_bridge_set_stp(ifname, on);
    }
    if (iface->bridge_vlan_aware >= 0) {
      rtnl_bridge_set_vlan_aware(ifname, iface->bridge_vlan_aware);
    }
    if (iface->bridge_ports && strcasecmp(iface->bridge_ports, "none") != 0) {
      char *ports = strdup(iface->bridge_ports);
      char *tok = strtok(ports, " \t");
      while (tok) {
        if (strcasecmp(tok, "none") == 0) { tok = strtok(NULL, " \t"); continue; }
        rtnl_bridge_add_port(ifname, tok);
        rtnl_link_up(tok);
        tok = strtok(NULL, " \t");
      }
      free(ports);
    }
  }

  // Entering a VRF flushes addresses: enslave first.
  if (iface->vrf_master) {
    rtnl_vrf_add_port(iface->vrf_master, ifname);
  }

  log_info("configure: link up %s", ifname);
  rtnl_link_up(ifname);

  if (iface_method_is(iface, "dhcp")) {
    if (dhcp_start(ifname) != 0) log_error("configure: dhcp failed for %s", ifname);
  }
  if (!iface_method_is(iface, "manual")) {
    for (struct iface_addr *a = iface->addrs; a; a = a->next) {
      log_info("configure: addr %s dev %s", a->address, ifname);
      rtnl_addr_add(ifname, a->address, a->netmask);
    }
  }
  if (iface->gateway) {
    log_info("configure: gateway %s via %s", iface->gateway, ifname);
    rtnl_route_add_default(iface->gateway, ifname);
  }
  if (iface->mtu) rtnl_link_set_mtu(ifname, iface->mtu);
  if (iface->hwaddress) rtnl_link_set_hwaddr(ifname, iface->hwaddress);
  if (iface->post_up) run_hook(iface->post_up);
}

// Teardown for one interface. The link-down flushes addresses and routes in
// the kernel; only the client and the hooks need action.
static void iface_teardown(const char *ifname) {
  struct linkd_iface *iface = ifaces_find(ifname);
  if (!iface) return;

  if (iface->pre_down && run_hook(iface->pre_down) != 0) return;
  dhcp_stop(ifname);
  rtnl_link_down(ifname);
  if (iface->post_down) run_hook(iface->post_down);
}

// Apply pass: bring up and configure every `auto` interface. VRF devices are
// created first because enslavement needs the master to exist.
int nl_apply_configured(void) {
  struct linkd_iface *cur;

  for (cur = ifaces_list(); cur; cur = cur->next) {
    if (!cur->auto_flag) continue;
    if (!iface_is_vrf(cur)) continue;
    log_info("apply: vrf %s table %d", cur->name, cur->vrf_table);
    rtnl_vrf_create(cur->name, (uint32_t)cur->vrf_table);
    rtnl_link_up(cur->name);
  }

  for (cur = ifaces_list(); cur; cur = cur->next) {
    if (!cur->auto_flag) continue;
    iface_configure(cur->name);
  }
  return 0;
}

static int handle_link(struct nlmsghdr *nh) {
  struct ifinfomsg *ifi = NLMSG_DATA(nh);
  struct rtattr *tb[IFLA_MAX + 1];
  char ifname[IF_NAMESIZE] = "";
  uint32_t mtu = 0;
  int master = 0;
  int is_vrf = 0;
  uint32_t vrf_table = 0;
  int len;

  len = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof(*ifi)));
  if (len < 0) return 0;
  parse_rtattr(tb, IFLA_MAX, IFLA_RTA(ifi), len);

  if (!tb[IFLA_IFNAME]) return 0;
  strncpy(ifname, RTA_DATA(tb[IFLA_IFNAME]), sizeof(ifname) - 1);
  if (tb[IFLA_MTU]) memcpy(&mtu, RTA_DATA(tb[IFLA_MTU]), sizeof(mtu));
  if (tb[IFLA_MASTER]) memcpy(&master, RTA_DATA(tb[IFLA_MASTER]), sizeof(master));

  // VRF masters carry linkinfo kind "vrf" with the table id nested inside
  // IFLA_INFO_DATA as IFLA_VRF_TABLE.
  if (tb[IFLA_LINKINFO]) {
    struct rtattr *li[IFLA_INFO_MAX + 1];
    struct rtattr *rta = RTA_DATA(tb[IFLA_LINKINFO]);
    int lilen = (int)RTA_PAYLOAD(tb[IFLA_LINKINFO]);
    parse_rtattr(li, IFLA_INFO_MAX, rta, lilen);
    if (li[IFLA_INFO_KIND] && !strcmp(RTA_DATA(li[IFLA_INFO_KIND]), "vrf")) {
      is_vrf = 1;
      if (li[IFLA_INFO_DATA]) {
        struct rtattr *vd[IFLA_VRF_MAX + 1];
        struct rtattr *vrta = RTA_DATA(li[IFLA_INFO_DATA]);
        int vlen = (int)RTA_PAYLOAD(li[IFLA_INFO_DATA]);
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
      // Removal drops tracking; a standing exclusion survives re-creation.
      if (vrf_table) nl_filter_untrack(vrf_table);
      vrf_master_remove(ifi->ifi_index);
      log_info("netlink: vrf %s removed", ifname);
    }
    link_seen_drop(ifname);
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

  // Dump replies update state only; configure/teardown run on events.
  if (nh->nlmsg_flags & NLM_F_MULTI) return 0;
  if (up && prev != 1) iface_configure(ifname);
  else if (!up && prev == 1) iface_teardown(ifname);
  return 0;
}

// Local address: IFA_LOCAL on point-to-point v4, else IFA_ADDRESS.
static int handle_addr(struct nlmsghdr *nh) {
  struct ifaddrmsg *ifa = NLMSG_DATA(nh);
  struct rtattr *tb[IFA_MAX + 1];
  char ifname[IF_NAMESIZE] = "";
  uint32_t table;
  int len;
  int del;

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
  struct ndmsg *ndm = NLMSG_DATA(nh);
  struct rtattr *tb[NDA_MAX + 1];
  char ifname[IF_NAMESIZE] = "";
  uint32_t table;
  int len;
  int del;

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
  struct rtmsg *rtm = NLMSG_DATA(nh);
  struct rtattr *tb[RTA_MAX + 1];
  uint32_t table;
  int len;
  int del;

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

int nl_open(void) {
  struct sockaddr_nl addr;
  int fd;
  int sndbuf = 256 * 1024;
  int rcvbuf = 2 * 1024 * 1024;

  fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
  if (fd < 0) {
    log_error("netlink: socket failed: %s", strerror(errno));
    return -1;
  }
  // SO_RCVBUFFORCE may fail unprivileged; event flow still works.
  if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf)) != 0) {
    log_warn("netlink: SO_RCVBUFFORCE failed: %s", strerror(errno));
  }
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

  memset(&addr, 0, sizeof(addr));
  addr.nl_family = AF_NETLINK;
  // RTMGRP_* are group bitmasks; RTNLGRP_* are group numbers.
  addr.nl_groups = RTMGRP_LINK | RTMGRP_NEIGH
    | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR
    | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    log_error("netlink: bind failed: %s", strerror(errno));
    close(fd);
    return -1;
  }
  return fd;
}

// Send one GET*+DUMP and dispatch matching replies through handle_nlmsg.
int nl_dump(int fd, uint16_t type, int family) {
  struct {
    struct nlmsghdr nh;
    struct rtgenmsg gen;
  } req;
  char buf[NL_BUFSZ];
  int done = 0;
  int rc = 0;

  memset(&req, 0, sizeof(req));
  req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.gen));
  req.nh.nlmsg_type = type;
  req.nh.nlmsg_flags = NLM_F_DUMP | NLM_F_REQUEST;
  req.nh.nlmsg_seq = ++nl_seq;
  req.nh.nlmsg_pid = 0;
  req.gen.rtgen_family = (uint8_t)family;

  if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
    log_error("netlink: dump send %u failed: %s", type, strerror(errno));
    return -1;
  }

  while (!done) {
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    struct nlmsghdr *h;
    int len;
    int pr = poll(&pfd, 1, 5000);
    if (pr <= 0) {
      log_error("netlink: dump recv %u timed out", type);
      return -1;
    }
    len = recv(fd, buf, sizeof(buf), 0);
    if (len < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
      log_error("netlink: dump recv %u failed: %s", type, strerror(errno));
      return -1;
    }
    h = (struct nlmsghdr *)buf;
    while (NLMSG_OK(h, len)) {
      if (h->nlmsg_seq && h->nlmsg_seq != nl_seq) goto next;
      if (h->nlmsg_type == NLMSG_DONE) {
        done = 1;
        break;
      }
      if (h->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *e = NLMSG_DATA(h);
        if (e->error) {
          log_error("netlink: dump %u error: %s", type, strerror(-e->error));
          rc = -1;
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

// Full converge: VRF map first (routes resolve against it), then links, RIFs,
// neighbours, routes.
int nl_resync(int fd) {
  int fails = 0;

  nl_filter_reset();
  vrf_map_reset();

  if (nl_dump(fd, RTM_GETLINK, AF_UNSPEC) != 0) fails++;
  if (nl_dump(fd, RTM_GETADDR, AF_INET) != 0) fails++;
  if (nl_dump(fd, RTM_GETADDR, AF_INET6) != 0) fails++;
  if (nl_dump(fd, RTM_GETNEIGH, AF_INET) != 0) fails++;
  if (nl_dump(fd, RTM_GETNEIGH, AF_INET6) != 0) fails++;
  if (nl_dump(fd, RTM_GETROUTE, AF_INET) != 0) fails++;
  if (nl_dump(fd, RTM_GETROUTE, AF_INET6) != 0) fails++;

  if (fails) {
    log_warn("netlink: resync finished with %d failures", fails);
    return -1;
  }
  log_info("netlink: resync complete");
  return 0;
}

static long elapsed_ms(const struct timespec *a, const struct timespec *b) {
  return (b->tv_sec - a->tv_sec) * 1000L + (b->tv_nsec - a->tv_nsec) / 1000000L;
}

int nl_run(int fd, int resync_interval_s) {
  static char buf[NL_BUFSZ];
  struct timespec last_resync;
  clock_gettime(CLOCK_MONOTONIC, &last_resync);

  while (!nl_stop) {
    dhcp_reap();

    // Netlink occupies slot 0; the control socket listener follows.
    struct pollfd pfds[1 + CTL_MAX_POLLFDS];
    int nfds = 1;
    struct timespec now;
    long wait_ms = 30000;
    int pr;

    pfds[0].fd = fd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    nfds += ctl_pollfds(&pfds[1], CTL_MAX_POLLFDS);

    clock_gettime(CLOCK_MONOTONIC, &now);
    if (resync_interval_s > 0) {
      long remain = resync_interval_s * 1000L - elapsed_ms(&last_resync, &now);
      if (remain <= 0) {
        // Log-and-continue with one immediate retry.
        if (nl_resync(fd) != 0) {
          log_warn("netlink: periodic resync failed, retrying once");
          if (nl_resync(fd) != 0) log_error("netlink: periodic resync retry failed");
        }
        clock_gettime(CLOCK_MONOTONIC, &last_resync);
        continue;
      }
      if (remain < wait_ms) wait_ms = remain;
    }

    pr = poll(pfds, nfds, (int)wait_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      log_error("netlink: poll failed: %s", strerror(errno));
      return -1;
    }
    if (!pr) continue;

    if (nfds > 1) ctl_dispatch(&pfds[1], nfds - 1);
    if (!(pfds[0].revents & POLLIN)) continue;

    for (;;) {
      struct nlmsghdr *h;
      struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
      struct msghdr msg;
      struct sockaddr_nl nladdr;
      ssize_t len;

      memset(&msg, 0, sizeof(msg));
      msg.msg_name = &nladdr;
      msg.msg_namelen = sizeof(nladdr);
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1;

      len = recvmsg(fd, &msg, 0);
      if (len < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
        if (errno == ENOBUFS) {
          // Expected under load, not exceptional: re-converge from dumps.
          log_warn("netlink: ENOBUFS, resyncing");
          if (nl_resync(fd) != 0) {
            log_warn("netlink: ENOBUFS resync failed, retrying once");
            nl_resync(fd);
          }
          clock_gettime(CLOCK_MONOTONIC, &last_resync);
          break;
        }
        log_error("netlink: recvmsg failed: %s", strerror(errno));
        return -1;
      }
      if (len == 0) break;
      if (msg.msg_flags & MSG_TRUNC) {
        log_warn("netlink: message truncated, resyncing");
        if (nl_resync(fd) != 0) nl_resync(fd);
        clock_gettime(CLOCK_MONOTONIC, &last_resync);
        break;
      }

      h = (struct nlmsghdr *)buf;
      while (NLMSG_OK(h, (int)len)) {
        if (h->nlmsg_type == NLMSG_ERROR) {
          struct nlmsgerr *e = NLMSG_DATA(h);
          if (e->error == -ENOBUFS) {
            log_warn("netlink: ENOBUFS via NLMSG_ERROR, resyncing");
            if (nl_resync(fd) != 0) nl_resync(fd);
            clock_gettime(CLOCK_MONOTONIC, &last_resync);
          } else if (e->error) {
            log_error("netlink: NLMSG_ERROR: %s", strerror(-e->error));
          }
        } else if (h->nlmsg_type != NLMSG_DONE) {
          handle_nlmsg(h);
        }
        h = NLMSG_NEXT(h, len);
      }
      // Non-blocking drain: keep reading until EAGAIN.
      if ((size_t)len < sizeof(buf)) break;
    }
  }
  return 0;
}
