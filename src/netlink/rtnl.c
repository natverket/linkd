#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rxi/log.h"

#include "rtnl.h"

#define NL_BUFSZ 8192

static int rtnl_open(void) {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) {
    log_error("rtnl: socket failed: %s", strerror(errno));
    return -1;
  }
  struct sockaddr_nl addr = {.nl_family = AF_NETLINK};
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    log_error("rtnl: bind failed: %s", strerror(errno));
    close(fd);
    return -1;
  }
  return fd;
}

static int rtnl_talk_ex(struct nlmsghdr *nh, int tolerate_eexist) {
  int fd = rtnl_open();
  if (fd < 0) return -1;

  struct sockaddr_nl nladdr = {.nl_family = AF_NETLINK};
  struct iovec       iov    = {.iov_base = nh, .iov_len = nh->nlmsg_len};
  struct msghdr      msg    = {.msg_name = &nladdr, .msg_namelen = sizeof(nladdr), .msg_iov = &iov, .msg_iovlen = 1};

  if (sendmsg(fd, &msg, 0) < 0) {
    log_error("rtnl: sendmsg failed: %s", strerror(errno));
    close(fd);
    return -1;
  }

  // Wait for ACK (NLMSG_ERROR with error 0) or NLMSG_DONE
  char          buf[NL_BUFSZ];
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  if (poll(&pfd, 1, 5000) <= 0) {
    log_error("rtnl: poll timeout");
    errno = ETIMEDOUT;
    close(fd);
    return -1;
  }
  ssize_t len = recv(fd, buf, sizeof(buf), 0);
  if (len < 0) {
    log_error("rtnl: recv failed: %s", strerror(errno));
    close(fd);
    return -1;
  }
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  while (NLMSG_OK(h, len)) {
    if (h->nlmsg_type == NLMSG_ERROR) {
      struct nlmsgerr *err = NLMSG_DATA(h);
      if (err->error == 0) {
        close(fd);
        return 0; // ACK
      } else {
        // EEXIST is success for idempotent applies
        if (err->error == -EEXIST && tolerate_eexist) {
          log_debug("rtnl: NLMSGERR EEXIST (treating as success)");
          close(fd);
          return 0;
        }
        errno = -err->error;
        log_error("rtnl: NLMSGERR %s", strerror(-err->error));
        close(fd);
        return -1;
      }
    }
    h = NLMSG_NEXT(h, len);
  }
  close(fd);
  return 0;
}

static int rtnl_talk(struct nlmsghdr *nh) {
  return rtnl_talk_ex(nh, 1);
}

static int addattr_l(struct nlmsghdr *n, int maxlen, int type, const void *data, int alen) {
  int            len = RTA_LENGTH(alen);
  struct rtattr *rta;
  if (NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(len) > (unsigned)maxlen) {
    log_error("rtnl: addattr_l overflow");
    return -1;
  }
  rta           = (struct rtattr *)(((char *)n) + NLMSG_ALIGN(n->nlmsg_len));
  rta->rta_type = type;
  rta->rta_len  = len;
  if (alen) memcpy(RTA_DATA(rta), data, alen);
  n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(len);
  return 0;
}

// Returns the nest's byte offset for addattr_nested_end(), or -1 on overflow.
static int addattr_nested_start(struct nlmsghdr *n, int maxlen, int type) {
  struct rtattr *rta = (struct rtattr *)(((char *)n) + NLMSG_ALIGN(n->nlmsg_len));
  if (NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(RTA_LENGTH(0)) > (unsigned)maxlen) {
    log_error("rtnl: addattr_nested_start overflow");
    return -1;
  }
  rta->rta_type = type;
  rta->rta_len  = RTA_LENGTH(0);
  n->nlmsg_len  = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(sizeof(*rta));
  return (char *)rta - (char *)n;
}

static void addattr_nested_end(struct nlmsghdr *n, int start) {
  struct rtattr *rta = (struct rtattr *)((char *)n + start);
  rta->rta_len       = (char *)n + NLMSG_ALIGN(n->nlmsg_len) - (char *)rta;
}

int rtnl_link_up(const char *ifname) {
  unsigned ifindex = if_nametoindex(ifname);
  if (!ifindex) {
    log_error("rtnl: link_up %s: if_nametoindex failed: %s", ifname, strerror(errno));
    return -1;
  }
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  nh->nlmsg_seq   = 0;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = ifindex;
  ifi->ifi_change = IFF_UP;
  ifi->ifi_flags  = IFF_UP;
  return rtnl_talk(nh);
}

int rtnl_link_down(const char *ifname) {
  unsigned ifindex = if_nametoindex(ifname);
  if (!ifindex) {
    log_error("rtnl: link_down %s: if_nametoindex failed", ifname);
    return -1;
  }
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = ifindex;
  ifi->ifi_change = IFF_UP;
  ifi->ifi_flags  = 0;
  return rtnl_talk(nh);
}

int rtnl_link_set_mtu(const char *ifname, int mtu) {
  unsigned ifindex = if_nametoindex(ifname);
  if (!ifindex) return -1;
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = ifindex;
  addattr_l(nh, sizeof(buf), IFLA_MTU, &mtu, sizeof(mtu));
  return rtnl_talk(nh);
}

int rtnl_link_set_hwaddr(const char *ifname, const char *hwaddr) {
  unsigned ifindex = if_nametoindex(ifname);
  if (!ifindex) return -1;
  unsigned char mac[6];
  if (sscanf(hwaddr, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) != 6) {
    log_error("rtnl: invalid hwaddr %s", hwaddr);
    return -1;
  }
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = ifindex;
  addattr_l(nh, sizeof(buf), IFLA_ADDRESS, mac, 6);
  return rtnl_talk(nh);
}

// Parse "10.0.0.1/24" or "10.0.0.1" + netmask, returns family, addr, prefixlen
static int parse_addr(const char *address, const char *netmask, int *family, unsigned char *addr, int *prefixlen) {
  char  ip[128];
  char *slash = strchr(address, '/');
  if (slash) {
    size_t iplen = slash - address;
    if (iplen >= sizeof(ip)) return -1;
    memcpy(ip, address, iplen);
    ip[iplen]  = '\0';
    *prefixlen = atoi(slash + 1);
  } else {
    strncpy(ip, address, sizeof(ip) - 1);
    ip[sizeof(ip) - 1] = '\0';
    if (netmask) {
      // netmask like 255.255.255.0 -> prefixlen
      struct in_addr nm;
      if (inet_pton(AF_INET, netmask, &nm) != 1) return -1;
      uint32_t m   = ntohl(nm.s_addr);
      int      len = 0;
      while (m & 0x80000000) {
        len++;
        m <<= 1;
      }
      *prefixlen = len;
    } else {
      *prefixlen = -1;
    }
  }
  // Try v4 then v6
  struct in_addr  a4;
  struct in6_addr a6;
  if (inet_pton(AF_INET, ip, &a4) == 1) {
    *family = AF_INET;
    memcpy(addr, &a4, 4);
    if (*prefixlen < 0) *prefixlen = 32;
    return 0;
  }
  if (inet_pton(AF_INET6, ip, &a6) == 1) {
    *family = AF_INET6;
    memcpy(addr, &a6, 16);
    if (*prefixlen < 0) *prefixlen = 128;
    return 0;
  }
  return -1;
}

int rtnl_addr_add(const char *ifname, const char *address, const char *netmask) {
  unsigned ifindex = if_nametoindex(ifname);
  if (!ifindex) {
    log_error("rtnl: addr_add %s: ifindex failed", ifname);
    return -1;
  }
  int           family, prefixlen;
  unsigned char addr[16];
  if (parse_addr(address, netmask, &family, addr, &prefixlen) != 0) {
    log_error("rtnl: addr_add %s: parse %s failed", ifname, address);
    return -1;
  }
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifaddrmsg *ifa;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len      = NLMSG_LENGTH(sizeof(*ifa));
  nh->nlmsg_type     = RTM_NEWADDR;
  nh->nlmsg_flags    = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  ifa                = NLMSG_DATA(nh);
  ifa->ifa_family    = family;
  ifa->ifa_prefixlen = prefixlen;
  ifa->ifa_flags     = 0;
  ifa->ifa_scope     = 0;
  ifa->ifa_index     = ifindex;
  int alen           = (family == AF_INET) ? 4 : 16;
  addattr_l(nh, sizeof(buf), IFA_LOCAL, addr, alen);
  addattr_l(nh, sizeof(buf), IFA_ADDRESS, addr, alen);
  int rc = rtnl_talk(nh);
  if (rc != 0) {
    // If EEXIST, treat as success (idempotent)
    log_debug("rtnl: addr_add %s %s/%d rc=%d", ifname, address, prefixlen, rc);
  }
  return rc;
}

int rtnl_addr_del(const char *ifname, const char *address, const char *netmask) {
  unsigned ifindex = if_nametoindex(ifname);
  if (!ifindex) return -1;
  int           family, prefixlen;
  unsigned char addr[16];
  if (parse_addr(address, netmask, &family, addr, &prefixlen) != 0) return -1;
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifaddrmsg *ifa;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len      = NLMSG_LENGTH(sizeof(*ifa));
  nh->nlmsg_type     = RTM_DELADDR;
  nh->nlmsg_flags    = NLM_F_REQUEST | NLM_F_ACK;
  ifa                = NLMSG_DATA(nh);
  ifa->ifa_family    = family;
  ifa->ifa_prefixlen = prefixlen;
  ifa->ifa_index     = ifindex;
  int alen           = (family == AF_INET) ? 4 : 16;
  addattr_l(nh, sizeof(buf), IFA_LOCAL, addr, alen);
  return rtnl_talk(nh);
}

int rtnl_route_add_default(const char *gateway, const char *ifname) {
  int           family;
  unsigned char gw[16];
  int           prefixlen;
  // gateway may be without prefix, default to /32 or /128
  if (parse_addr(gateway, NULL, &family, gw, &prefixlen) != 0) return -1;
  // For default route, we ignore prefixlen and use 0
  char             buf[NL_BUFSZ];
  struct nlmsghdr *nh = (struct nlmsghdr *)buf;
  struct rtmsg    *rtm;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len     = NLMSG_LENGTH(sizeof(*rtm));
  nh->nlmsg_type    = RTM_NEWROUTE;
  nh->nlmsg_flags   = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  rtm               = NLMSG_DATA(nh);
  rtm->rtm_family   = family;
  rtm->rtm_dst_len  = 0;
  rtm->rtm_src_len  = 0;
  rtm->rtm_tos      = 0;
  rtm->rtm_table    = RT_TABLE_MAIN;
  rtm->rtm_protocol = RTPROT_BOOT;
  rtm->rtm_scope    = RT_SCOPE_UNIVERSE;
  rtm->rtm_type     = RTN_UNICAST;
  int alen          = (family == AF_INET) ? 4 : 16;
  addattr_l(nh, sizeof(buf), RTA_GATEWAY, gw, alen);
  if (ifname) {
    unsigned ifindex = if_nametoindex(ifname);
    if (ifindex) addattr_l(nh, sizeof(buf), RTA_OIF, &ifindex, sizeof(ifindex));
  }
  return rtnl_talk(nh);
}

int rtnl_route_del_default(const char *gateway, const char *ifname) {
  int           family;
  unsigned char gw[16];
  int           prefixlen;
  if (parse_addr(gateway, NULL, &family, gw, &prefixlen) != 0) return -1;
  char             buf[NL_BUFSZ];
  struct nlmsghdr *nh = (struct nlmsghdr *)buf;
  struct rtmsg    *rtm;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len    = NLMSG_LENGTH(sizeof(*rtm));
  nh->nlmsg_type   = RTM_DELROUTE;
  nh->nlmsg_flags  = NLM_F_REQUEST | NLM_F_ACK;
  rtm              = NLMSG_DATA(nh);
  rtm->rtm_family  = family;
  rtm->rtm_dst_len = 0;
  rtm->rtm_table   = RT_TABLE_MAIN;
  int alen         = (family == AF_INET) ? 4 : 16;
  addattr_l(nh, sizeof(buf), RTA_GATEWAY, gw, alen);
  if (ifname) {
    unsigned ifindex = if_nametoindex(ifname);
    if (ifindex) addattr_l(nh, sizeof(buf), RTA_OIF, &ifindex, sizeof(ifindex));
  }
  return rtnl_talk(nh);
}

int rtnl_vlan_create(const char *name, const char *rawdev, int vlan_id) {
  unsigned rawidx = if_nametoindex(rawdev);
  if (!rawidx) {
    log_error("rtnl: vlan %s: rawdev %s not found", name, rawdev);
    return -1;
  }
  // Check if already exists
  if (if_nametoindex(name) != 0) {
    log_info("rtnl: vlan %s already exists", name);
    return 0;
  }
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  addattr_l(nh, sizeof(buf), IFLA_IFNAME, name, strlen(name) + 1);
  addattr_l(nh, sizeof(buf), IFLA_LINK, &rawidx, sizeof(rawidx));
  int nest = addattr_nested_start(nh, sizeof(buf), IFLA_LINKINFO);
  if (nest < 0) return -1;
  addattr_l(nh, sizeof(buf), IFLA_INFO_KIND, "vlan", 5);
  int nest2 = addattr_nested_start(nh, sizeof(buf), IFLA_INFO_DATA);
  if (nest2 < 0) return -1;
  addattr_l(nh, sizeof(buf), IFLA_VLAN_ID, &vlan_id, sizeof(vlan_id));
  addattr_nested_end(nh, nest2);
  addattr_nested_end(nh, nest);
  return rtnl_talk(nh);
}

int rtnl_bridge_create(const char *name) {
  if (if_nametoindex(name) != 0) {
    log_info("rtnl: bridge %s already exists", name);
    return 0;
  }
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  addattr_l(nh, sizeof(buf), IFLA_IFNAME, name, strlen(name) + 1);
  int nest = addattr_nested_start(nh, sizeof(buf), IFLA_LINKINFO);
  if (nest < 0) return -1;
  addattr_l(nh, sizeof(buf), IFLA_INFO_KIND, "bridge", 7);
  addattr_nested_end(nh, nest);
  return rtnl_talk(nh);
}

// VRF device bound to a routing table: enslaved interfaces resolve routes in
// IFLA_VRF_TABLE. Requires CONFIG_NET_VRF.
int rtnl_vrf_create(const char *name, uint32_t table) {
  if (!name || !table) return -1;
  if (if_nametoindex(name) != 0) {
    log_info("rtnl: vrf %s already exists", name);
    return 0;
  }
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  addattr_l(nh, sizeof(buf), IFLA_IFNAME, name, strlen(name) + 1);
  int nest = addattr_nested_start(nh, sizeof(buf), IFLA_LINKINFO);
  if (nest < 0) return -1;
  addattr_l(nh, sizeof(buf), IFLA_INFO_KIND, "vrf", 4);
  int nest2 = addattr_nested_start(nh, sizeof(buf), IFLA_INFO_DATA);
  if (nest2 < 0) return -1;
  addattr_l(nh, sizeof(buf), IFLA_VRF_TABLE, &table, sizeof(table));
  addattr_nested_end(nh, nest2);
  addattr_nested_end(nh, nest);
  log_info("rtnl: vrf %s table %u", name, table);
  return rtnl_talk(nh);
}

// Enslave to a VRF: same IFLA_MASTER as bridge enslavement, kind differs.
int rtnl_vrf_add_port(const char *vrf, const char *port) {
  unsigned vidx = if_nametoindex(vrf);
  unsigned pidx = if_nametoindex(port);
  if (!vidx || !pidx) {
    log_error("rtnl: vrf_add_port %s -> %s: ifindex not found (%u, %u)", port, vrf, pidx, vidx);
    return -1;
  }
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = pidx;
  addattr_l(nh, sizeof(buf), IFLA_MASTER, &vidx, sizeof(vidx));
  log_info("rtnl: vrf %s enslave %s", vrf, port);
  return rtnl_talk(nh);
}

int rtnl_bridge_set_stp(const char *name, bool on) {
  unsigned ifindex = if_nametoindex(name);
  if (!ifindex) return -1;
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = ifindex;
  int nest        = addattr_nested_start(nh, sizeof(buf), IFLA_LINKINFO);
  if (nest < 0) return -1;
  addattr_l(nh, sizeof(buf), IFLA_INFO_KIND, "bridge", 7);
  int nest2 = addattr_nested_start(nh, sizeof(buf), IFLA_INFO_DATA);
  if (nest2 < 0) return -1;
  uint8_t stp = on ? 1 : 0;
  addattr_l(nh, sizeof(buf), IFLA_BR_STP_STATE, &stp, sizeof(stp));
  addattr_nested_end(nh, nest2);
  addattr_nested_end(nh, nest);
  return rtnl_talk(nh);
}

int rtnl_bridge_set_vlan_aware(const char *name, bool on) {
  unsigned ifindex = if_nametoindex(name);
  if (!ifindex) return -1;
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = ifindex;
  int nest        = addattr_nested_start(nh, sizeof(buf), IFLA_LINKINFO);
  if (nest < 0) return -1;
  addattr_l(nh, sizeof(buf), IFLA_INFO_KIND, "bridge", 7);
  int nest2 = addattr_nested_start(nh, sizeof(buf), IFLA_INFO_DATA);
  if (nest2 < 0) return -1;
  uint8_t vlan = on ? 1 : 0;
  addattr_l(nh, sizeof(buf), IFLA_BR_VLAN_FILTERING, &vlan, sizeof(vlan));
  addattr_nested_end(nh, nest2);
  addattr_nested_end(nh, nest);
  return rtnl_talk(nh);
}

int rtnl_bridge_add_port(const char *br, const char *port) {
  unsigned bridx = if_nametoindex(br);
  unsigned pidx  = if_nametoindex(port);
  if (!bridx || !pidx) {
    log_error("rtnl: bridge_add_port %s -> %s: ifindex not found (%u, %u)", port, br, pidx, bridx);
    return -1;
  }
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = pidx;
  addattr_l(nh, sizeof(buf), IFLA_MASTER, &bridx, sizeof(bridx));
  return rtnl_talk(nh);
}

int rtnl_bridge_del_port(const char *br, const char *port) {
  (void)br;
  unsigned pidx = if_nametoindex(port);
  if (!pidx) return -1;
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = pidx;
  // Master 0 releases the port.
  uint32_t zero = 0;
  addattr_l(nh, sizeof(buf), IFLA_MASTER, &zero, sizeof(zero));
  return rtnl_talk(nh);
}

// ---------------------------------------------------------------------------
// Read path for the query tools.

#define QUERY_BUFSZ (32 * 1024)

static void parse_rtattr(struct rtattr **tb, int max, struct rtattr *rta, int len) {
  memset(tb, 0, sizeof(struct rtattr *) * (max + 1));
  while (RTA_OK(rta, len)) {
    if (rta->rta_type <= max) tb[rta->rta_type] = rta;
    rta = RTA_NEXT(rta, len);
  }
}

// Read replies until DONE/ERROR or the handler signals done (1), error (-1).
static int rtnl_read(int fd, int (*on_msg)(struct nlmsghdr *, void *), void *ud) {
  char buf[QUERY_BUFSZ];

  for (;;) {
    struct pollfd    pfd = {.fd = fd, .events = POLLIN};
    struct nlmsghdr *h;
    ssize_t          len;

    if (poll(&pfd, 1, 5000) <= 0) {
      errno = ETIMEDOUT;
      return -1;
    }
    len = recv(fd, buf, sizeof(buf), 0);
    if (len < 0) return -1;

    h = (struct nlmsghdr *)buf;
    while (NLMSG_OK(h, (int)len)) {
      int r;
      if (h->nlmsg_type == NLMSG_DONE) return 0;
      if (h->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *e = NLMSG_DATA(h);
        if (e->error == 0) return 0;
        errno = -e->error;
        return -1;
      }
      r = on_msg(h, ud);
      if (r != 0) return r < 0 ? -1 : 0;
      h = NLMSG_NEXT(h, len);
    }
  }
}

// colon-separated hex, iproute2 ll_addr_n2a shape
static void lladdr_to_text(const unsigned char *a, int n, char *out, size_t len) {
  size_t used = 0;
  out[0]      = '\0';
  for (int i = 0; i < n; i++) {
    int w = snprintf(out + used, len - used, i ? ":%02x" : "%02x", a[i]);
    if (w <= 0 || (size_t)w >= len - used) break;
    used += (size_t)w;
  }
}

static void info_from_link(struct nlmsghdr *h, struct rtnl_link_info *out) {
  struct ifinfomsg *ifi = NLMSG_DATA(h);
  struct rtattr    *tb[IFLA_MAX + 1];
  int               len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*ifi)));

  if (len < 0) return;
  parse_rtattr(tb, IFLA_MAX, IFLA_RTA(ifi), len);

  out->index     = ifi->ifi_index;
  out->flags     = ifi->ifi_flags;
  out->type      = ifi->ifi_type;
  out->operstate = -1;
  out->linkmode  = -1;
  if (tb[IFLA_IFNAME]) snprintf(out->name, sizeof(out->name), "%s", (char *)RTA_DATA(tb[IFLA_IFNAME]));
  if (tb[IFLA_MTU]) memcpy(&out->mtu, RTA_DATA(tb[IFLA_MTU]), sizeof(int));
  if (tb[IFLA_ADDRESS])
    lladdr_to_text(RTA_DATA(tb[IFLA_ADDRESS]), (int)RTA_PAYLOAD(tb[IFLA_ADDRESS]), out->hwaddr, sizeof(out->hwaddr));
  if (tb[IFLA_BROADCAST])
    lladdr_to_text(
      RTA_DATA(tb[IFLA_BROADCAST]),
      (int)RTA_PAYLOAD(tb[IFLA_BROADCAST]),
      out->broadcast,
      sizeof(out->broadcast)
    );
  if (tb[IFLA_TXQLEN]) memcpy(&out->txq_len, RTA_DATA(tb[IFLA_TXQLEN]), sizeof(out->txq_len));
  if (tb[IFLA_GROUP]) memcpy(&out->group, RTA_DATA(tb[IFLA_GROUP]), sizeof(out->group));
  if (tb[IFLA_MASTER]) memcpy(&out->master_if, RTA_DATA(tb[IFLA_MASTER]), sizeof(out->master_if));
  if (tb[IFLA_LINK]) memcpy(&out->link_if, RTA_DATA(tb[IFLA_LINK]), sizeof(out->link_if));
  if (tb[IFLA_OPERSTATE]) out->operstate = (int)*(unsigned char *)RTA_DATA(tb[IFLA_OPERSTATE]);
  if (tb[IFLA_LINKMODE]) out->linkmode = (int)*(unsigned char *)RTA_DATA(tb[IFLA_LINKMODE]);
  if (tb[IFLA_QDISC]) snprintf(out->qdisc, sizeof(out->qdisc), "%s", (char *)RTA_DATA(tb[IFLA_QDISC]));
}

struct links_ctx {
  struct rtnl_link_info *arr;
  int                    n, cap;
  int                    want_index; // 0 = all
  int                    failed;
};

static int links_on_msg(struct nlmsghdr *h, void *ud) {
  struct links_ctx *ctx = ud;

  if (h->nlmsg_type != RTM_NEWLINK) return 0;
  if (ctx->n >= ctx->cap) {
    int                    cap   = ctx->cap ? ctx->cap * 2 : 32;
    struct rtnl_link_info *grown = realloc(ctx->arr, sizeof(*grown) * (size_t)cap);
    if (!grown) {
      ctx->failed = 1;
      return -1;
    }
    ctx->arr = grown;
    ctx->cap = cap;
  }
  if (ctx->want_index) {
    struct ifinfomsg *ifi = NLMSG_DATA(h);
    if ((int)ifi->ifi_index != ctx->want_index) return 0;
  }
  memset(&ctx->arr[ctx->n], 0, sizeof(ctx->arr[ctx->n]));
  info_from_link(h, &ctx->arr[ctx->n]);
  ctx->n++;
  return ctx->want_index ? 1 : 0;
}

static int addrs_on_msg(struct nlmsghdr *h, void *ud) {
  struct links_ctx      *ctx = ud;
  struct ifaddrmsg      *ifa;
  struct rtattr         *tb[IFA_MAX + 1];
  struct rtnl_link_info *info = NULL;
  void                  *bytes;
  char                   text[64];
  int                    len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*ifa)));

  if (h->nlmsg_type != RTM_NEWADDR) return 0;
  ifa = NLMSG_DATA(h);
  if (ifa->ifa_family != AF_INET && ifa->ifa_family != AF_INET6) return 0;
  if (len < 0) return 0;
  parse_rtattr(tb, IFA_MAX, IFA_RTA(ifa), len);

  // IFA_LOCAL preferred on point-to-point v4.
  bytes = tb[IFA_LOCAL] ? RTA_DATA(tb[IFA_LOCAL]) : (tb[IFA_ADDRESS] ? RTA_DATA(tb[IFA_ADDRESS]) : NULL);
  if (!bytes) return 0;
  if (!inet_ntop(ifa->ifa_family, bytes, text, sizeof(text))) return 0;

  for (int i = 0; i < ctx->n; i++) {
    if (ctx->arr[i].index == (int)ifa->ifa_index) {
      info = &ctx->arr[i];
      break;
    }
  }
  if (!info) return 0;
  if (info->addr_n >= RTNL_MAX_ADDR) {
    info->addr_truncated = 1;
    return 0;
  }

  info->addrs[info->addr_n].family    = ifa->ifa_family;
  info->addrs[info->addr_n].prefixlen = ifa->ifa_prefixlen;
  snprintf(info->addrs[info->addr_n].text, sizeof(info->addrs[info->addr_n].text), "%s", text);
  info->addr_n++;
  return 0;
}

// Dump links, then addresses; returns ctx filled with matched state.
static int dump_links_addrs(int want_index, struct links_ctx *ctx) {
  struct {
    struct nlmsghdr nh;
    union {
      struct ifinfomsg ifi;
      struct rtgenmsg  gen;
    } m;
  } req;
  int fd, rc;

  memset(ctx, 0, sizeof(*ctx));
  ctx->want_index = want_index;

  fd = rtnl_open();
  if (fd < 0) return -1;

  memset(&req, 0, sizeof(req));
  req.nh.nlmsg_len  = NLMSG_LENGTH(sizeof(struct ifinfomsg));
  req.nh.nlmsg_type = RTM_GETLINK;
  // index 0 is not a valid single get: the all-links walk must be a dump
  req.nh.nlmsg_flags   = NLM_F_REQUEST | (want_index ? 0 : NLM_F_DUMP);
  req.nh.nlmsg_seq     = 1;
  req.m.ifi.ifi_family = AF_UNSPEC;
  req.m.ifi.ifi_index  = (unsigned)want_index;
  if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
    rc = -1;
  } else if (rtnl_read(fd, links_on_msg, ctx) != 0) {
    rc = -1;
  } else if (ctx->want_index && ctx->n == 0) {
    errno = ENODEV;
    rc    = -1;
  } else {
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len       = NLMSG_LENGTH(sizeof(struct rtgenmsg));
    req.nh.nlmsg_type      = RTM_GETADDR;
    req.nh.nlmsg_flags     = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq       = 2;
    req.m.gen.rtgen_family = AF_UNSPEC;
    if (send(fd, &req, req.nh.nlmsg_len, 0) < 0 || rtnl_read(fd, addrs_on_msg, ctx) != 0) {
      rc = -1;
    } else {
      rc = 0;
    }
  }
  close(fd);
  return rc;
}

int rtnl_link_query(const char *ifname, struct rtnl_link_info *out) {
  struct links_ctx ctx;
  unsigned         ifindex = if_nametoindex(ifname);
  int              rc;

  if (!ifindex) return -1;
  rc = dump_links_addrs((int)ifindex, &ctx);
  if (rc == 0 && ctx.n > 0) *out = ctx.arr[0];
  free(ctx.arr);
  return rc;
}

int rtnl_links_query(int (*on_link)(const struct rtnl_link_info *info, void *ud), void *ud) {
  struct links_ctx ctx;
  int              rc = dump_links_addrs(0, &ctx);

  if (ctx.failed) rc = -1;
  for (int i = 0; rc == 0 && i < ctx.n; i++) {
    if (on_link(&ctx.arr[i], ud) != 0) rc = -1;
  }
  free(ctx.arr);
  return rc;
}

// ---------------------------------------------------------------------------
// Tool paths: strict acks (EEXIST surfaces), structured addr/route/neigh reads.

int rtnl_link_set_name(const char *ifname, const char *newname) {
  unsigned          ifindex = if_nametoindex(ifname);
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;

  if (!ifindex) return -1;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = ifindex;
  // UAPI has no IFLA_NEW_IFNAME: do_setlink renames via IFLA_IFNAME
  addattr_l(nh, sizeof(buf), IFLA_IFNAME, newname, (int)strlen(newname) + 1);
  return rtnl_talk_ex(nh, 0);
}

static void addr_to_text(int family, const void *bytes, char *out, size_t len) {
  out[0] = '\0';
  if (family == AF_INET || family == AF_INET6) inet_ntop(family, bytes, out, (socklen_t)len);
}

// colon-separated hex pairs -> bytes
static int lladdr_parse(const char *text, unsigned char *out, size_t cap, int *outlen) {
  const char *p = text;
  int         n = 0;

  if (!*p) return -1;
  for (;;) {
    char         *end;
    unsigned long v = strtoul(p, &end, 16);
    if (end == p || v > 0xff || (size_t)n >= cap) return -1;
    out[n++] = (unsigned char)v;
    if (*end == '\0') break;
    if (*end != ':' || end[1] == '\0') return -1;
    p = end + 1;
  }
  *outlen = n;
  return 0;
}

static int default_addr_scope(int family, const unsigned char *addr) {
  if (family == AF_INET && addr[0] == 127) return RT_SCOPE_HOST;
  if (family == AF_INET6) {
    struct in6_addr a6;
    memcpy(&a6, addr, sizeof(a6));
    if (IN6_IS_ADDR_LINKLOCAL(&a6)) return RT_SCOPE_LINK;
  }
  return RT_SCOPE_UNIVERSE;
}

int rtnl_addr_add_ex(const char *ifname, const char *address, const char *label, int scope) {
  unsigned          ifindex = if_nametoindex(ifname);
  int               family, prefixlen;
  unsigned char     addr[16];
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifaddrmsg *ifa;
  int               alen;

  if (!ifindex) {
    errno = ENODEV;
    return -1;
  }
  if (parse_addr(address, NULL, &family, addr, &prefixlen) != 0) {
    errno = EINVAL;
    return -1;
  }
  if (!strchr(address, '/')) {
    errno = EINVAL;
    return -1;
  }
  alen = family == AF_INET ? 4 : 16;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len      = NLMSG_LENGTH(sizeof(*ifa));
  nh->nlmsg_type     = RTM_NEWADDR;
  nh->nlmsg_flags    = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  ifa                = NLMSG_DATA(nh);
  ifa->ifa_family    = (unsigned char)family;
  ifa->ifa_prefixlen = (unsigned char)prefixlen;
  ifa->ifa_scope     = (unsigned char)(scope >= 0 ? scope : default_addr_scope(family, addr));
  ifa->ifa_index     = ifindex;
  addattr_l(nh, sizeof(buf), IFA_LOCAL, addr, alen);
  addattr_l(nh, sizeof(buf), IFA_ADDRESS, addr, alen);
  if (label) addattr_l(nh, sizeof(buf), IFA_LABEL, label, (int)strlen(label) + 1);
  return rtnl_talk_ex(nh, 0);
}

int rtnl_addr_del_ex(const char *ifname, const char *address) {
  unsigned          ifindex = if_nametoindex(ifname);
  int               family, prefixlen;
  unsigned char     addr[16];
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifaddrmsg *ifa;
  int               alen;

  if (!ifindex) {
    errno = ENODEV;
    return -1;
  }
  if (parse_addr(address, NULL, &family, addr, &prefixlen) != 0) {
    errno = EINVAL;
    return -1;
  }
  alen = family == AF_INET ? 4 : 16;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len      = NLMSG_LENGTH(sizeof(*ifa));
  nh->nlmsg_type     = RTM_DELADDR;
  nh->nlmsg_flags    = NLM_F_REQUEST | NLM_F_ACK;
  ifa                = NLMSG_DATA(nh);
  ifa->ifa_family    = (unsigned char)family;
  ifa->ifa_prefixlen = (unsigned char)prefixlen;
  ifa->ifa_index     = ifindex;
  addattr_l(nh, sizeof(buf), IFA_LOCAL, addr, alen);
  return rtnl_talk_ex(nh, 0);
}

static void addr_rec_from_msg(struct nlmsghdr *h, struct rtnl_addr_rec *rec) {
  struct ifaddrmsg *ifa = NLMSG_DATA(h);
  struct rtattr    *tb[IFA_MAX + 1];
  int               len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*ifa)));
  const void       *local;
  int               alen;

  memset(rec, 0, sizeof(*rec));
  rec->proto = -1;
  if (len < 0) return;
  parse_rtattr(tb, IFA_MAX, IFA_RTA(ifa), len);

  rec->family    = ifa->ifa_family;
  rec->prefixlen = ifa->ifa_prefixlen;
  rec->scope     = ifa->ifa_scope;
  rec->flags     = ifa->ifa_flags;
  rec->ifindex   = ifa->ifa_index;
  alen           = rec->family == AF_INET ? 4 : 16;
  if (tb[IFA_FLAGS] && RTA_PAYLOAD(tb[IFA_FLAGS]) >= (int)sizeof(rec->flags))
    memcpy(&rec->flags, RTA_DATA(tb[IFA_FLAGS]), sizeof(rec->flags));
  local = tb[IFA_LOCAL] ? RTA_DATA(tb[IFA_LOCAL]) : (tb[IFA_ADDRESS] ? RTA_DATA(tb[IFA_ADDRESS]) : NULL);
  if (!local) return;
  addr_to_text(rec->family, local, rec->local, sizeof(rec->local));
  if (tb[IFA_ADDRESS] && RTA_PAYLOAD(tb[IFA_ADDRESS]) >= (size_t)alen &&
      memcmp(RTA_DATA(tb[IFA_ADDRESS]), local, (size_t)alen))
    addr_to_text(rec->family, RTA_DATA(tb[IFA_ADDRESS]), rec->peer, sizeof(rec->peer));
  if (tb[IFA_BROADCAST]) addr_to_text(rec->family, RTA_DATA(tb[IFA_BROADCAST]), rec->broadcast, sizeof(rec->broadcast));
  if (tb[IFA_LABEL]) snprintf(rec->label, sizeof(rec->label), "%s", (char *)RTA_DATA(tb[IFA_LABEL]));
  if (tb[IFA_PROTO]) rec->proto = (int)*(unsigned char *)RTA_DATA(tb[IFA_PROTO]);
  if (tb[IFA_CACHEINFO] && RTA_PAYLOAD(tb[IFA_CACHEINFO]) >= (int)sizeof(struct ifa_cacheinfo)) {
    struct ifa_cacheinfo *ci = RTA_DATA(tb[IFA_CACHEINFO]);
    rec->has_cache           = 1;
    rec->preferred_lft       = ci->ifa_prefered;
    rec->valid_lft           = ci->ifa_valid;
  }
}

struct addr_walk {
  int (*cb)(const struct rtnl_addr_rec *, void *);
  void *ud;
};

static int addr_walk_msg(struct nlmsghdr *h, void *ud) {
  struct addr_walk    *w = ud;
  struct rtnl_addr_rec rec;

  if (h->nlmsg_type != RTM_NEWADDR) return 0;
  addr_rec_from_msg(h, &rec);
  if (!rec.local[0]) return 0;
  return w->cb(&rec, w->ud);
}

int rtnl_addr_dump(int family, int (*on_addr)(const struct rtnl_addr_rec *, void *), void *ud) {
  struct {
    struct nlmsghdr nh;
    struct rtgenmsg gen;
  } req;
  struct addr_walk w = {on_addr, ud};
  int              fd, rc;

  memset(&req, 0, sizeof(req));
  req.nh.nlmsg_len     = NLMSG_LENGTH(sizeof(req.gen));
  req.nh.nlmsg_type    = RTM_GETADDR;
  req.nh.nlmsg_flags   = NLM_F_REQUEST | NLM_F_DUMP;
  req.nh.nlmsg_seq     = 1;
  req.gen.rtgen_family = (unsigned char)family;

  fd = rtnl_open();
  if (fd < 0) return -1;
  if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
    rc = -1;
  } else {
    rc = rtnl_read(fd, addr_walk_msg, &w);
  }
  close(fd);
  return rc;
}

struct flush_ctx {
  unsigned int ifindex;
  int          deleted;
  int          failed;
};

static int flush_on_addr(const struct rtnl_addr_rec *rec, void *ud) {
  struct flush_ctx *fc = ud;
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifaddrmsg *ifa;
  int               family, prefixlen;
  unsigned char     addr[16];
  int               alen;

  if (rec->ifindex != fc->ifindex) return 0;
  if (parse_addr(rec->local, NULL, &family, addr, &prefixlen) != 0) return -1;
  alen = family == AF_INET ? 4 : 16;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len      = NLMSG_LENGTH(sizeof(*ifa));
  nh->nlmsg_type     = RTM_DELADDR;
  nh->nlmsg_flags    = NLM_F_REQUEST | NLM_F_ACK;
  ifa                = NLMSG_DATA(nh);
  ifa->ifa_family    = (unsigned char)family;
  ifa->ifa_prefixlen = (unsigned char)rec->prefixlen;
  ifa->ifa_index     = rec->ifindex;
  addattr_l(nh, sizeof(buf), IFA_LOCAL, addr, alen);
  if (rtnl_talk_ex(nh, 0) != 0) {
    // vanished between dump and delete: not a flush failure
    if (errno == EADDRNOTAVAIL || errno == ESRCH) return 0;
    fc->failed = 1;
    return -1;
  }
  fc->deleted++;
  return 0;
}

int rtnl_addr_flush(const char *ifname) {
  struct flush_ctx fc = {0, 0, 0};
  int              round;

  fc.ifindex = if_nametoindex(ifname);
  if (!fc.ifindex) return -1;
  for (round = 0; round < 16; round++) {
    int before = fc.deleted;
    if (rtnl_addr_dump(AF_UNSPEC, flush_on_addr, &fc) != 0) return -1;
    if (fc.deleted == before) break;
  }
  if (fc.failed) return -1;
  return fc.deleted;
}

static void rtm_fill_table(struct nlmsghdr *nh, int maxlen, struct rtmsg *rtm, unsigned int table) {
  if (table > 255) {
    rtm->rtm_table = RT_TABLE_COMPAT;
    addattr_l(nh, maxlen, RTA_TABLE, &table, sizeof(table));
  } else {
    rtm->rtm_table = (unsigned char)table;
  }
}

// iproute2 default-scope policy (unset scope): v6 universe; v4 local/nat host,
// broadcast/multicast/anycast link, gw-less unicast link, unicast del nowhere
static int route_default_scope(int cmd, int family, const struct rtnl_route_req *req) {
  int type = req->type ? req->type : RTN_UNICAST;

  if (family != AF_INET) return RT_SCOPE_UNIVERSE;
  switch (type) {
  case RTN_LOCAL:
  case RTN_NAT:
    return RT_SCOPE_HOST;
  case RTN_BROADCAST:
  case RTN_MULTICAST:
  case RTN_ANYCAST:
    return RT_SCOPE_LINK;
  case RTN_UNICAST:
    if (cmd == RTM_DELROUTE) return RT_SCOPE_NOWHERE;
    return req->via ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
  default:
    return RT_SCOPE_UNIVERSE;
  }
}

int rtnl_route_modify(int cmd, int flags, const struct rtnl_route_req *req) {
  char             buf[NL_BUFSZ];
  struct nlmsghdr *nh = (struct nlmsghdr *)buf;
  struct rtmsg    *rtm;
  unsigned char    dst[16] = {0}, gw[16] = {0}, src[16] = {0};
  int              family  = req->family;
  int              dst_len = req->dst_len;
  int              alen, f, pl;
  unsigned         ifindex = 0;

  if (family != AF_INET && family != AF_INET6) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  alen = family == AF_INET ? 4 : 16;

  if (req->dst && req->dst[0] && strcmp(req->dst, "default")) {
    if (parse_addr(req->dst, NULL, &f, dst, &pl) != 0 || f != family) {
      errno = EINVAL;
      return -1;
    }
    if (dst_len < 0) dst_len = pl;
  } else if (dst_len < 0) {
    dst_len = 0;
  }
  if (req->via) {
    if (parse_addr(req->via, NULL, &f, gw, &pl) != 0 || f != family) {
      errno = EINVAL;
      return -1;
    }
  }
  if (req->src) {
    if (parse_addr(req->src, NULL, &f, src, &pl) != 0 || f != family) {
      errno = EINVAL;
      return -1;
    }
  }
  if (req->dev) {
    ifindex = if_nametoindex(req->dev);
    if (!ifindex) return -1;
  }

  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len     = NLMSG_LENGTH(sizeof(*rtm));
  nh->nlmsg_type    = cmd;
  nh->nlmsg_flags   = NLM_F_REQUEST | NLM_F_ACK | flags;
  rtm               = NLMSG_DATA(nh);
  rtm->rtm_family   = (unsigned char)family;
  rtm->rtm_dst_len  = (unsigned char)dst_len;
  rtm->rtm_protocol = RTPROT_BOOT;
  rtm->rtm_scope    = (unsigned char)route_default_scope(cmd, family, req);
  rtm->rtm_type     = (unsigned char)(req->type ? req->type : RTN_UNICAST);
  rtm_fill_table(nh, sizeof(buf), rtm, req->table);
  if (dst_len > 0) addattr_l(nh, sizeof(buf), RTA_DST, dst, alen);
  if (req->via) addattr_l(nh, sizeof(buf), RTA_GATEWAY, gw, alen);
  if (ifindex) addattr_l(nh, sizeof(buf), RTA_OIF, &ifindex, sizeof(ifindex));
  if (req->src) addattr_l(nh, sizeof(buf), RTA_PREFSRC, src, alen);
  if (req->metric >= 0) {
    uint32_t m = (uint32_t)req->metric;
    addattr_l(nh, sizeof(buf), RTA_PRIORITY, &m, sizeof(m));
  }
  return rtnl_talk_ex(nh, 0);
}

static unsigned int route_table_of_msg(struct rtmsg *rtm, struct rtattr **tb) {
  unsigned int table = rtm->rtm_table;
  if (table == RT_TABLE_COMPAT && tb[RTA_TABLE] && RTA_PAYLOAD(tb[RTA_TABLE]) >= (int)sizeof(table)) {
    memcpy(&table, RTA_DATA(tb[RTA_TABLE]), sizeof(table));
  }
  return table;
}

static void route_rec_from_msg(struct nlmsghdr *h, struct rtnl_route_rec *rec) {
  struct rtmsg  *rtm = NLMSG_DATA(h);
  struct rtattr *tb[RTA_MAX + 1];
  int            len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*rtm)));
  int            alen;

  memset(rec, 0, sizeof(*rec));
  rec->metric = -1;
  rec->pref   = -1;
  rec->uid    = -1;
  if (len < 0) return;
  parse_rtattr(tb, RTA_MAX, RTM_RTA(rtm), len);

  rec->family  = rtm->rtm_family;
  rec->type    = rtm->rtm_type;
  rec->proto   = rtm->rtm_protocol;
  rec->scope   = rtm->rtm_scope;
  rec->flags   = rtm->rtm_flags;
  rec->dst_len = rtm->rtm_dst_len;
  rec->src_len = rtm->rtm_src_len;
  rec->table   = route_table_of_msg(rtm, tb);
  alen         = rec->family == AF_INET ? 4 : rec->family == AF_INET6 ? 16 : 0;

  if (alen) {
    if (tb[RTA_DST]) addr_to_text(rec->family, RTA_DATA(tb[RTA_DST]), rec->dst, sizeof(rec->dst));
    if (tb[RTA_SRC]) addr_to_text(rec->family, RTA_DATA(tb[RTA_SRC]), rec->from, sizeof(rec->from));
    if (tb[RTA_GATEWAY]) addr_to_text(rec->family, RTA_DATA(tb[RTA_GATEWAY]), rec->gateway, sizeof(rec->gateway));
    if (tb[RTA_PREFSRC]) addr_to_text(rec->family, RTA_DATA(tb[RTA_PREFSRC]), rec->prefsrc, sizeof(rec->prefsrc));
  }
  if (tb[RTA_OIF] && RTA_PAYLOAD(tb[RTA_OIF]) >= (int)sizeof(rec->oif))
    memcpy(&rec->oif, RTA_DATA(tb[RTA_OIF]), sizeof(rec->oif));
  if (tb[RTA_PRIORITY] && RTA_PAYLOAD(tb[RTA_PRIORITY]) >= 4) {
    uint32_t m;
    memcpy(&m, RTA_DATA(tb[RTA_PRIORITY]), sizeof(m));
    rec->metric = (int)m;
  }
  if (tb[RTA_PREF]) rec->pref = (int)*(unsigned char *)RTA_DATA(tb[RTA_PREF]);
  if (tb[RTA_UID] && RTA_PAYLOAD(tb[RTA_UID]) >= 4) {
    uint32_t u;
    memcpy(&u, RTA_DATA(tb[RTA_UID]), sizeof(u));
    rec->uid = (int)u;
  }
  if (tb[RTA_CACHEINFO]) rec->has_cache = 1;

  if (tb[RTA_MULTIPATH]) {
    struct rtnexthop *nhp  = RTA_DATA(tb[RTA_MULTIPATH]);
    int               nlen = (int)RTA_PAYLOAD(tb[RTA_MULTIPATH]);

    while (nlen >= (int)sizeof(*nhp) && rec->nh_n < RTNL_MAX_NH) {
      struct rtattr      *ntb[RTA_MAX + 1];
      struct rtnl_nh_rec *out = &rec->nh[rec->nh_n];

      if (nhp->rtnh_len > nlen) break;
      parse_rtattr(ntb, RTA_MAX, RTNH_DATA(nhp), nhp->rtnh_len - (int)sizeof(*nhp));
      if (alen && ntb[RTA_GATEWAY])
        addr_to_text(rec->family, RTA_DATA(ntb[RTA_GATEWAY]), out->gateway, sizeof(out->gateway));
      out->oif    = nhp->rtnh_ifindex;
      out->weight = (unsigned int)nhp->rtnh_hops + 1;
      out->onlink = (nhp->rtnh_flags & RTNH_F_ONLINK) ? 1 : 0;
      rec->nh_n++;
      nlen -= NLMSG_ALIGN(nhp->rtnh_len);
      nhp = RTNH_NEXT(nhp);
    }
  }
}

struct route_walk {
  int (*cb)(const struct rtnl_route_rec *, void *);
  void *ud;
  int   single; // stop after the first route (route get)
};

static int route_walk_msg(struct nlmsghdr *h, void *ud) {
  struct route_walk    *w = ud;
  struct rtnl_route_rec rec;
  int                   r;

  if (h->nlmsg_type != RTM_NEWROUTE) return 0;
  route_rec_from_msg(h, &rec);
  r = w->cb(&rec, w->ud);
  if (w->single) return r != 0 ? r : 1;
  return r;
}

int rtnl_route_dump(int family, unsigned int table, int (*on_route)(const struct rtnl_route_rec *, void *), void *ud) {
  struct {
    struct nlmsghdr nh;
    struct rtmsg    rtm;
    char            extra[64];
  } req;
  struct route_walk w = {on_route, ud, 0};
  int               fd, rc;

  memset(&req, 0, sizeof(req));
  req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(req.rtm));
  req.nh.nlmsg_type  = RTM_GETROUTE;
  req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  req.nh.nlmsg_seq   = 1;
  req.rtm.rtm_family = (unsigned char)family;
  // the kernel reads the table filter only when the request carries attrs:
  // set the 8-bit field and always append RTA_TABLE
  req.rtm.rtm_table = table <= 255 ? (unsigned char)table : RT_TABLE_COMPAT;
  addattr_l(&req.nh, (int)sizeof(req), RTA_TABLE, &table, sizeof(table));

  fd = rtnl_open();
  if (fd < 0) return -1;
  // the kernel applies the table filter only on strict-check sockets
  {
    int strict = 1;
    if (setsockopt(fd, SOL_NETLINK, NETLINK_GET_STRICT_CHK, &strict, sizeof(strict)) != 0)
      log_debug("rtnl: NETLINK_GET_STRICT_CHK unavailable, table filter not enforced");
  }
  if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
    rc = -1;
  } else {
    rc = rtnl_read(fd, route_walk_msg, &w);
  }
  close(fd);
  return rc;
}

int rtnl_route_get(
  int         family,
  const char *dst,
  const char *from,
  int (*on_route)(const struct rtnl_route_rec *, void *),
  void *ud
) {
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct rtmsg     *rtm;
  struct route_walk w = {on_route, ud, 1};
  unsigned char     dbytes[16], fbytes[16];
  int               f, pl, alen, fd, rc;

  if (parse_addr(dst, NULL, &f, dbytes, &pl) != 0) {
    errno = EINVAL;
    return -1;
  }
  if (family != AF_UNSPEC && family != f) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  family = f;
  alen   = family == AF_INET ? 4 : 16;

  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len    = NLMSG_LENGTH(sizeof(*rtm));
  nh->nlmsg_type   = RTM_GETROUTE;
  nh->nlmsg_flags  = NLM_F_REQUEST | NLM_F_ACK;
  nh->nlmsg_seq    = 1;
  rtm              = NLMSG_DATA(nh);
  rtm->rtm_family  = (unsigned char)family;
  rtm->rtm_dst_len = (unsigned char)(alen * 8);
  rtm->rtm_type    = RTN_UNICAST;
  addattr_l(nh, sizeof(buf), RTA_DST, dbytes, alen);
  if (from) {
    if (parse_addr(from, NULL, &f, fbytes, &pl) != 0 || f != family) {
      errno = EINVAL;
      return -1;
    }
    rtm->rtm_src_len = (unsigned char)(alen * 8);
    addattr_l(nh, sizeof(buf), RTA_SRC, fbytes, alen);
  }

  fd = rtnl_open();
  if (fd < 0) return -1;
  if (send(fd, buf, nh->nlmsg_len, 0) < 0) {
    rc = -1;
  } else {
    rc = rtnl_read(fd, route_walk_msg, &w);
  }
  close(fd);
  return rc;
}

static void neigh_rec_from_msg(struct nlmsghdr *h, struct rtnl_neigh_rec *rec) {
  struct ndmsg  *ndm = NLMSG_DATA(h);
  struct rtattr *tb[NDA_MAX + 1];
  int            len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm)));
  struct rtattr *rta = (struct rtattr *)(((char *)ndm) + NLMSG_ALIGN(sizeof(*ndm)));

  memset(rec, 0, sizeof(*rec));
  if (len < 0) return;
  parse_rtattr(tb, NDA_MAX, rta, len);

  rec->family  = ndm->ndm_family;
  rec->ifindex = ndm->ndm_ifindex;
  rec->state   = ndm->ndm_state;
  rec->flags   = ndm->ndm_flags;
  if (tb[NDA_DST]) addr_to_text(rec->family, RTA_DATA(tb[NDA_DST]), rec->dst, sizeof(rec->dst));
  if (tb[NDA_LLADDR])
    lladdr_to_text(RTA_DATA(tb[NDA_LLADDR]), (int)RTA_PAYLOAD(tb[NDA_LLADDR]), rec->lladdr, sizeof(rec->lladdr));
}

struct neigh_walk {
  int (*cb)(const struct rtnl_neigh_rec *, void *);
  void        *ud;
  unsigned int ifindex;
};

static int neigh_walk_msg(struct nlmsghdr *h, void *ud) {
  struct neigh_walk    *w = ud;
  struct rtnl_neigh_rec rec;

  if (h->nlmsg_type != RTM_NEWNEIGH) return 0;
  neigh_rec_from_msg(h, &rec);
  if (w->ifindex && rec.ifindex != w->ifindex) return 0;
  if (!rec.dst[0]) return 0;
  return w->cb(&rec, w->ud);
}

int rtnl_neigh_dump(int family, const char *dev, int (*on_neigh)(const struct rtnl_neigh_rec *, void *), void *ud) {
  struct {
    struct nlmsghdr nh;
    struct rtgenmsg gen;
  } req;
  struct neigh_walk w = {on_neigh, ud, 0};
  int               fd, rc;

  if (dev) {
    w.ifindex = if_nametoindex(dev);
    if (!w.ifindex) return -1;
  }
  memset(&req, 0, sizeof(req));
  req.nh.nlmsg_len     = NLMSG_LENGTH(sizeof(req.gen));
  req.nh.nlmsg_type    = RTM_GETNEIGH;
  req.nh.nlmsg_flags   = NLM_F_REQUEST | NLM_F_DUMP;
  req.nh.nlmsg_seq     = 1;
  req.gen.rtgen_family = (unsigned char)family;

  fd = rtnl_open();
  if (fd < 0) return -1;
  if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
    rc = -1;
  } else {
    rc = rtnl_read(fd, neigh_walk_msg, &w);
  }
  close(fd);
  return rc;
}

int rtnl_neigh_modify(int cmd, int flags, const char *dev, const char *dst, const char *lladdr, int state) {
  char             buf[NL_BUFSZ];
  struct nlmsghdr *nh = (struct nlmsghdr *)buf;
  struct ndmsg    *ndm;
  unsigned char    dbytes[16], lbytes[32];
  int              f, pl, llen = 0, alen;
  unsigned         ifindex;

  if (parse_addr(dst, NULL, &f, dbytes, &pl) != 0) {
    errno = EINVAL;
    return -1;
  }
  alen    = f == AF_INET ? 4 : 16;
  ifindex = if_nametoindex(dev);
  if (!ifindex) return -1;
  if (lladdr && lladdr_parse(lladdr, lbytes, sizeof(lbytes), &llen) != 0) {
    errno = EINVAL;
    return -1;
  }

  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len    = NLMSG_LENGTH(sizeof(*ndm));
  nh->nlmsg_type   = cmd;
  nh->nlmsg_flags  = NLM_F_REQUEST | NLM_F_ACK | flags;
  ndm              = NLMSG_DATA(nh);
  ndm->ndm_family  = (unsigned char)f;
  ndm->ndm_ifindex = (int)ifindex;
  ndm->ndm_state   = (unsigned short)state;
  addattr_l(nh, sizeof(buf), NDA_DST, dbytes, alen);
  if (llen) addattr_l(nh, sizeof(buf), NDA_LLADDR, lbytes, llen);
  return rtnl_talk_ex(nh, 0);
}
