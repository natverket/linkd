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
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <linux/if_arp.h>
#include <linux/fib_rules.h>
#include <linux/ip.h> // struct iphdr for if_tunnel.h
#include <linux/if_tunnel.h>

#include "rxi/log.h"

#include "rtnl.h"

#define NL_BUFSZ 8192

// UAPI gaps in the host headers (values from the running kernel's uapi)
#ifndef IFLA_VETH_INFO
#define IFLA_VETH_INFO 1
#endif
#ifndef IFA_MC_USERS
#define IFA_MC_USERS 13
#endif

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

// ifinfomsg follows the nlmsghdr before IFLA attrs
static int addattr_raw(struct nlmsghdr *n, int maxlen, const void *data, int dlen) {
  int pad = NLMSG_ALIGN(dlen);
  if (NLMSG_ALIGN(n->nlmsg_len) + (unsigned)pad > (unsigned)maxlen) {
    log_error("rtnl: addattr_raw overflow");
    return -1;
  }
  memcpy((char *)n + NLMSG_ALIGN(n->nlmsg_len), data, dlen);
  n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + pad;
  return 0;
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

// routable address byte count; other families are handled nowhere in this
// builder (iproute2 dispatches per family: ipaddress.c, route.c)
int rtnl_addr_family_len(int family) {
  switch (family) {
  case AF_INET:
    return 4;
  case AF_INET6:
    return 16;
  default:
    return -1;
  }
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
  int alen           = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }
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
  int alen           = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  addattr_l(nh, sizeof(buf), IFA_LOCAL, addr, alen);
  return rtnl_talk(nh);
}

int rtnl_route_add_default(const char *gateway, const char *ifname, int metric) {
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
  // inet.defn/inet6.defn: "ip route add default via GW ... onlink"
  rtm->rtm_flags = RTNH_F_ONLINK;
  int alen       = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  addattr_l(nh, sizeof(buf), RTA_GATEWAY, gw, alen);
  if (ifname) {
    unsigned ifindex = if_nametoindex(ifname);
    if (ifindex) addattr_l(nh, sizeof(buf), RTA_OIF, &ifindex, sizeof(ifindex));
  }
  if (metric >= 0) {
    unsigned prio = (unsigned)metric;
    addattr_l(nh, sizeof(buf), RTA_PRIORITY, &prio, sizeof(prio));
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
  int alen         = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }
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
  // kernel uapi: IFLA_BR_STP_STATE is NLA_U32 (br_policy); u8 fails ERANGE
  uint32_t stp = on ? 1 : 0;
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
// Device creation: one RTM_NEWLINK + IFLA_LINKINFO builder for every kind.

static const char *const bond_mode_tbl[] =
  {"balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb", NULL};
static const char *const bond_arp_validate_tbl[] =
  {"none", "active", "backup", "all", "filter", "filter_active", "filter_backup", NULL};
static const char *const bond_arp_all_targets_tbl[] = {"any", "all", NULL};
static const char *const bond_pr_reselect_tbl[]     = {"always", "better", "failure", NULL};
static const char *const bond_fail_over_mac_tbl[]   = {"none", "active", "follow", NULL};
static const char *const bond_xmit_hash_tbl[] =
  {"layer2", "layer3+4", "layer2+3", "encap2+3", "encap3+4", "vlan+srcmac", NULL};
static const char *const bond_lacp_rate_tbl[]   = {"slow", "fast", NULL};
static const char *const bond_lacp_active_tbl[] = {"off", "on", NULL};
static const char *const bond_ad_select_tbl[]   = {"stable", "bandwidth", "count", "actor_port_prio", NULL};

struct bond_opt_def {
  const char        *name;
  int                attr;
  int                size;   // payload bytes
  const char *const *values; // enum names, value = index; NULL = number
  int                is_dev; // value is a device name
};

static const struct bond_opt_def bond_opts[] = {
  {"mode", IFLA_BOND_MODE, 1, bond_mode_tbl, 0},
  {"active_slave", IFLA_BOND_ACTIVE_SLAVE, 4, NULL, 1},
  {"primary", IFLA_BOND_PRIMARY, 4, NULL, 1},
  {"miimon", IFLA_BOND_MIIMON, 4, NULL, 0},
  {"updelay", IFLA_BOND_UPDELAY, 4, NULL, 0},
  {"downdelay", IFLA_BOND_DOWNDELAY, 4, NULL, 0},
  {"peer_notify_delay", IFLA_BOND_PEER_NOTIF_DELAY, 4, NULL, 0},
  {"use_carrier", IFLA_BOND_USE_CARRIER, 1, NULL, 0},
  {"arp_interval", IFLA_BOND_ARP_INTERVAL, 4, NULL, 0},
  {"arp_validate", IFLA_BOND_ARP_VALIDATE, 4, bond_arp_validate_tbl, 0},
  {"arp_all_targets", IFLA_BOND_ARP_ALL_TARGETS, 4, bond_arp_all_targets_tbl, 0},
  {"arp_missed_max", IFLA_BOND_MISSED_MAX, 1, NULL, 0},
  {"primary_reselect", IFLA_BOND_PRIMARY_RESELECT, 1, bond_pr_reselect_tbl, 0},
  {"fail_over_mac", IFLA_BOND_FAIL_OVER_MAC, 1, bond_fail_over_mac_tbl, 0},
  {"xmit_hash_policy", IFLA_BOND_XMIT_HASH_POLICY, 1, bond_xmit_hash_tbl, 0},
  {"resend_igmp", IFLA_BOND_RESEND_IGMP, 4, NULL, 0},
  {"num_grat_arp", IFLA_BOND_NUM_PEER_NOTIF, 1, NULL, 0},
  {"num_unsol_na", IFLA_BOND_NUM_PEER_NOTIF, 1, NULL, 0},
  {"all_slaves_active", IFLA_BOND_ALL_SLAVES_ACTIVE, 1, NULL, 0},
  {"min_links", IFLA_BOND_MIN_LINKS, 4, NULL, 0},
  {"lp_interval", IFLA_BOND_LP_INTERVAL, 4, NULL, 0},
  {"packets_per_slave", IFLA_BOND_PACKETS_PER_SLAVE, 4, NULL, 0},
  {"lacp_rate", IFLA_BOND_AD_LACP_RATE, 1, bond_lacp_rate_tbl, 0},
  {"lacp_active", IFLA_BOND_AD_LACP_ACTIVE, 1, bond_lacp_active_tbl, 0},
  {"ad_select", IFLA_BOND_AD_SELECT, 1, bond_ad_select_tbl, 0},
  {"ad_actor_sys_prio", IFLA_BOND_AD_ACTOR_SYS_PRIO, 2, NULL, 0},
  {"ad_user_port_key", IFLA_BOND_AD_USER_PORT_KEY, 2, NULL, 0},
  {"tlb_dynamic_lb", IFLA_BOND_TLB_DYNAMIC_LB, 1, NULL, 0},
  {"coupled_control", IFLA_BOND_COUPLED_CONTROL, 1, bond_lacp_active_tbl, 0},
};

static int bond_name_eq(const char *a, const char *b) {
  for (; *a && *b; a++, b++) {
    char ca = (*a == '-') ? '_' : *a;
    char cb = (*b == '-') ? '_' : *b;
    if (ca != cb) return 0;
  }
  return *a == *b;
}

_Static_assert(
  sizeof(bond_opts) / sizeof(bond_opts[0]) <= RTNL_BOND_MAX_OPTS,
  "bond_opts wider than RTNL_BOND_MAX_OPTS"
);

static const struct bond_opt_def *bond_opt_lookup(const char *name) {
  for (size_t i = 0; i < sizeof(bond_opts) / sizeof(bond_opts[0]); i++) {
    if (bond_name_eq(bond_opts[i].name, name)) return &bond_opts[i];
  }
  return NULL;
}

static int enum_value(const char *const *names, const char *value, uint32_t *out) {
  for (int i = 0; names[i]; i++) {
    if (!strcmp(names[i], value)) {
      *out = (uint32_t)i;
      return 0;
    }
  }
  return -1;
}

// number, or enum name from def->values, limited to def->size bytes.
// 0 ok, -2 bad text (EINVAL) or over width (ERANGE)
static int bond_opt_value(const struct bond_opt_def *def, const char *value, uint32_t *out) {
  char         *end;
  unsigned long n = strtoul(value, &end, 0);
  uint32_t      v;

  if (*end) {
    if (!def->values || enum_value(def->values, value, &v) != 0) {
      errno = EINVAL;
      return -2;
    }
  } else {
    v = (uint32_t)n;
  }
  if (def->size < 4 && v > (0xffffffffu >> (32 - def->size * 8))) {
    errno = ERANGE;
    return -2;
  }
  *out = v;
  return 0;
}

int rtnl_bond_opt_check(const char *name, const char *value) {
  const struct bond_opt_def *def;
  uint32_t                   v;

  if (!name || !value) return -1;
  def = bond_opt_lookup(name);
  if (!def) return -1;
  if (def->is_dev) return 0; // device options resolve to an ifindex at apply
  return bond_opt_value(def, value, &v);
}

int rtnl_bond_opt_set(struct rtnl_link_new *cfg, const char *name, const char *value) {
  const struct bond_opt_def *def;
  uint32_t                   v;

  if (!cfg || !name || !value || cfg->bond_n >= RTNL_BOND_MAX_OPTS) {
    errno = EINVAL;
    return -1;
  }
  def = bond_opt_lookup(name);
  if (!def) {
    log_error("rtnl: bond: unknown option %s", name);
    errno = EINVAL;
    return -1;
  }

  if (def->is_dev) {
    unsigned idx = if_nametoindex(value);
    if (!idx) {
      log_error("rtnl: bond option %s: device %s not found", name, value);
      return -3;
    }
    v = idx;
  } else if (bond_opt_value(def, value, &v) != 0) {
    log_error("rtnl: bond option %s: bad value %s", name, value);
    return -2;
  }

  // duplicate option: last value wins (ifupdown stanza semantics)
  for (int i = 0; i < cfg->bond_n; i++) {
    if (cfg->bond[i].attr == def->attr) {
      cfg->bond[i].val = v;
      return 0;
    }
  }
  cfg->bond[cfg->bond_n].attr = def->attr;
  cfg->bond[cfg->bond_n].size = def->size;
  cfg->bond[cfg->bond_n].val  = v;
  cfg->bond_n++;
  return 0;
}

// apply bond options to an existing bond: indexed RTM_NEWLINK with
// IFLA_LINKINFO kind "bond" and the options in IFLA_INFO_DATA (bond_changelink)
int rtnl_bond_opts_set(const char *name, const struct rtnl_link_new *cfg) {
  unsigned          ifindex = if_nametoindex(name);
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;
  int               nest, n2;

  if (!ifindex || !cfg || cfg->bond_n <= 0) {
    errno = EINVAL;
    return -1;
  }
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = ifindex;
  nest            = addattr_nested_start(nh, sizeof(buf), IFLA_LINKINFO);
  if (nest < 0) return -1;
  addattr_l(nh, sizeof(buf), IFLA_INFO_KIND, "bond", 5);
  n2 = addattr_nested_start(nh, sizeof(buf), IFLA_INFO_DATA);
  if (n2 < 0) return -1;
  for (int i = 0; i < cfg->bond_n; i++)
    addattr_l(nh, sizeof(buf), cfg->bond[i].attr, &cfg->bond[i].val, cfg->bond[i].size);
  addattr_nested_end(nh, n2);
  addattr_nested_end(nh, nest);
  return rtnl_talk(nh);
}

static int linkinfo_fill_vxlan(struct nlmsghdr *nh, int maxlen, const struct rtnl_link_new *cfg) {
  int nest = addattr_nested_start(nh, maxlen, IFLA_INFO_DATA);
  if (nest < 0) return -1;
  uint32_t id = (uint32_t)cfg->vxlan_id;
  addattr_l(nh, maxlen, IFLA_VXLAN_ID, &id, sizeof(id));
  if (cfg->vxlan_remote) {
    struct in_addr  a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, cfg->vxlan_remote, &a4) == 1)
      addattr_l(nh, maxlen, IFLA_VXLAN_GROUP, &a4, sizeof(a4));
    else if (inet_pton(AF_INET6, cfg->vxlan_remote, &a6) == 1)
      addattr_l(nh, maxlen, IFLA_VXLAN_GROUP6, &a6, sizeof(a6));
    else {
      errno = EINVAL;
      return -1;
    }
  }
  if (cfg->vxlan_local) {
    struct in_addr  a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, cfg->vxlan_local, &a4) == 1)
      addattr_l(nh, maxlen, IFLA_VXLAN_LOCAL, &a4, sizeof(a4));
    else if (inet_pton(AF_INET6, cfg->vxlan_local, &a6) == 1)
      addattr_l(nh, maxlen, IFLA_VXLAN_LOCAL6, &a6, sizeof(a6));
    else {
      errno = EINVAL;
      return -1;
    }
  }
  if (cfg->vxlan_dev) {
    unsigned idx = if_nametoindex(cfg->vxlan_dev);
    if (!idx) return -1;
    addattr_l(nh, maxlen, IFLA_VXLAN_LINK, &idx, sizeof(idx));
  }
  if (cfg->vxlan_port) {
    uint16_t p = htons(cfg->vxlan_port);
    addattr_l(nh, maxlen, IFLA_VXLAN_PORT, &p, sizeof(p));
  }
  if (cfg->vxlan_ttl >= 0) {
    uint8_t t = (uint8_t)cfg->vxlan_ttl;
    addattr_l(nh, maxlen, IFLA_VXLAN_TTL, &t, sizeof(t));
  }
  if (cfg->vxlan_tos >= 0) {
    uint8_t t = (uint8_t)cfg->vxlan_tos;
    addattr_l(nh, maxlen, IFLA_VXLAN_TOS, &t, sizeof(t));
  }
  if (cfg->vxlan_learning >= 0) {
    uint8_t l = (uint8_t)(cfg->vxlan_learning != 0);
    addattr_l(nh, maxlen, IFLA_VXLAN_LEARNING, &l, sizeof(l));
  }
  if (cfg->vxlan_udp_csum >= 0) {
    uint8_t csum = (uint8_t)(cfg->vxlan_udp_csum != 0);
    addattr_l(nh, maxlen, IFLA_VXLAN_UDP_CSUM, &csum, sizeof(csum));
  }
  if (cfg->vxlan_ageing) addattr_l(nh, maxlen, IFLA_VXLAN_AGEING, &cfg->vxlan_ageing, sizeof(cfg->vxlan_ageing));
  addattr_nested_end(nh, nest);
  return 0;
}

static int linkinfo_fill_tunnel(struct nlmsghdr *nh, int maxlen, const struct rtnl_link_new *cfg) {
  int nest = addattr_nested_start(nh, maxlen, IFLA_INFO_DATA);
  if (nest < 0) return -1;
  // gre/gretap data is parsed against IFLA_GRE_*, not IFLA_IPTUN_*
  if (cfg->link) {
    unsigned idx = if_nametoindex(cfg->link);
    if (!idx) return -1;
    addattr_l(nh, maxlen, IFLA_GRE_LINK, &idx, sizeof(idx));
  }
  if (cfg->tunnel_local) {
    struct in_addr a4;
    if (inet_pton(AF_INET, cfg->tunnel_local, &a4) != 1) {
      errno = EINVAL;
      return -1;
    }
    addattr_l(nh, maxlen, IFLA_GRE_LOCAL, &a4, sizeof(a4));
  }
  if (cfg->tunnel_remote) {
    struct in_addr a4;
    if (inet_pton(AF_INET, cfg->tunnel_remote, &a4) != 1) {
      errno = EINVAL;
      return -1;
    }
    addattr_l(nh, maxlen, IFLA_GRE_REMOTE, &a4, sizeof(a4));
  }
  if (cfg->tunnel_ttl >= 0) {
    uint8_t t = (uint8_t)cfg->tunnel_ttl;
    addattr_l(nh, maxlen, IFLA_GRE_TTL, &t, sizeof(t));
  }
  if (cfg->tunnel_tos >= 0) {
    uint8_t t = (uint8_t)cfg->tunnel_tos;
    addattr_l(nh, maxlen, IFLA_GRE_TOS, &t, sizeof(t));
  }
  addattr_nested_end(nh, nest);
  return 0;
}

static int linkinfo_fill(struct nlmsghdr *nh, int maxlen, const struct rtnl_link_new *cfg) {
  int nest = addattr_nested_start(nh, maxlen, IFLA_LINKINFO);
  if (nest < 0) return -1;
  addattr_l(nh, maxlen, IFLA_INFO_KIND, cfg->kind, (int)strlen(cfg->kind) + 1);

  if (!strcmp(cfg->kind, "veth") && cfg->veth_peer) {
    int n2 = addattr_nested_start(nh, maxlen, IFLA_INFO_DATA);
    if (n2 < 0) return -1;
    int n3 = addattr_nested_start(nh, maxlen, IFLA_VETH_INFO);
    if (n3 < 0) return -1;
    struct ifinfomsg pim = {.ifi_family = AF_UNSPEC};
    if (addattr_raw(nh, maxlen, &pim, (int)sizeof(pim)) != 0) return -1;
    addattr_l(nh, maxlen, IFLA_IFNAME, cfg->veth_peer, (int)strlen(cfg->veth_peer) + 1);
    addattr_nested_end(nh, n3);
    addattr_nested_end(nh, n2);
  } else if (!strcmp(cfg->kind, "vlan")) {
    int n2 = addattr_nested_start(nh, maxlen, IFLA_INFO_DATA);
    if (n2 < 0) return -1;
    uint16_t id = (uint16_t)cfg->vlan_id;
    addattr_l(nh, maxlen, IFLA_VLAN_ID, &id, sizeof(id));
    addattr_nested_end(nh, n2);
  } else if (!strcmp(cfg->kind, "macvlan") && cfg->macvlan_mode) {
    int n2 = addattr_nested_start(nh, maxlen, IFLA_INFO_DATA);
    if (n2 < 0) return -1;
    addattr_l(nh, maxlen, IFLA_MACVLAN_MODE, &cfg->macvlan_mode, sizeof(cfg->macvlan_mode));
    addattr_nested_end(nh, n2);
  } else if (!strcmp(cfg->kind, "vrf")) {
    int n2 = addattr_nested_start(nh, maxlen, IFLA_INFO_DATA);
    if (n2 < 0) return -1;
    addattr_l(nh, maxlen, IFLA_VRF_TABLE, &cfg->vrf_table, sizeof(cfg->vrf_table));
    addattr_nested_end(nh, n2);
  } else if (!strcmp(cfg->kind, "bridge") && cfg->bridge_vlan_filtering >= 0) {
    int n2 = addattr_nested_start(nh, maxlen, IFLA_INFO_DATA);
    if (n2 < 0) return -1;
    uint8_t vf = (uint8_t)(cfg->bridge_vlan_filtering != 0);
    addattr_l(nh, maxlen, IFLA_BR_VLAN_FILTERING, &vf, sizeof(vf));
    addattr_nested_end(nh, n2);
  } else if (!strcmp(cfg->kind, "bond") && cfg->bond_n > 0) {
    int n2 = addattr_nested_start(nh, maxlen, IFLA_INFO_DATA);
    if (n2 < 0) return -1;
    for (int i = 0; i < cfg->bond_n; i++)
      addattr_l(nh, maxlen, cfg->bond[i].attr, &cfg->bond[i].val, cfg->bond[i].size);
    addattr_nested_end(nh, n2);
  } else if (!strcmp(cfg->kind, "vxlan")) {
    if (cfg->vxlan_id < 0) {
      errno = EINVAL;
      return -1;
    }
    if (linkinfo_fill_vxlan(nh, maxlen, cfg) != 0) return -1;
  } else if (!strcmp(cfg->kind, "gre") || !strcmp(cfg->kind, "gretap")) {
    if (linkinfo_fill_tunnel(nh, maxlen, cfg) != 0) return -1;
  }

  addattr_nested_end(nh, nest);
  return 0;
}

int rtnl_link_add(const struct rtnl_link_new *cfg) {
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;

  if (!cfg || !cfg->name || !cfg->kind) {
    errno = EINVAL;
    return -1;
  }
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  addattr_l(nh, sizeof(buf), IFLA_IFNAME, cfg->name, (int)strlen(cfg->name) + 1);
  // vlan and macvlan take the parent at top level; vxlan and the tunnels
  // carry their underlay inside kind data
  if (cfg->link && (!strcmp(cfg->kind, "vlan") || !strcmp(cfg->kind, "macvlan"))) {
    unsigned idx = if_nametoindex(cfg->link);
    if (!idx) return -1;
    addattr_l(nh, sizeof(buf), IFLA_LINK, &idx, sizeof(idx));
  }
  if (cfg->mtu) addattr_l(nh, sizeof(buf), IFLA_MTU, &cfg->mtu, sizeof(cfg->mtu));
  if (linkinfo_fill(nh, sizeof(buf), cfg) != 0) return -1;
  return rtnl_talk_ex(nh, 0);
}

int rtnl_link_del(const char *name) {
  unsigned          ifindex = if_nametoindex(name);
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;

  if (!ifindex) return -1;
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_DELLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = ifindex;
  return rtnl_talk_ex(nh, 0);
}

int rtnl_link_set_master(const char *dev, const char *master) {
  unsigned          ifindex = if_nametoindex(dev);
  unsigned          midx    = 0;
  char              buf[NL_BUFSZ];
  struct nlmsghdr  *nh = (struct nlmsghdr *)buf;
  struct ifinfomsg *ifi;

  if (!ifindex) return -1;
  if (master) {
    midx = if_nametoindex(master);
    if (!midx) {
      errno = ENODEV;
      return -1;
    }
  }
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*ifi));
  nh->nlmsg_type  = RTM_NEWLINK;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  ifi             = NLMSG_DATA(nh);
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index  = ifindex;
  addattr_l(nh, sizeof(buf), IFLA_MASTER, &midx, sizeof(midx));
  return rtnl_talk_ex(nh, 0);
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

// gre prints endpoints as addresses; no link/ether line
static void link_lladdr_to_text(int arptype, const unsigned char *a, int n, char *out, size_t len) {
  if ((arptype == ARPHRD_IPGRE || arptype == ARPHRD_TUNNEL || arptype == ARPHRD_SIT) && n == 4) {
    out[0] = '\0';
    inet_ntop(AF_INET, a, out, (socklen_t)len);
    return;
  }
  if (arptype == ARPHRD_IP6GRE && n == 16) {
    out[0] = '\0';
    inet_ntop(AF_INET6, a, out, (socklen_t)len);
    return;
  }
  lladdr_to_text(a, n, out, len);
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
    link_lladdr_to_text(
      out->type,
      RTA_DATA(tb[IFLA_ADDRESS]),
      (int)RTA_PAYLOAD(tb[IFLA_ADDRESS]),
      out->hwaddr,
      sizeof(out->hwaddr)
    );
  if (tb[IFLA_BROADCAST])
    link_lladdr_to_text(
      out->type,
      RTA_DATA(tb[IFLA_BROADCAST]),
      (int)RTA_PAYLOAD(tb[IFLA_BROADCAST]),
      out->broadcast,
      sizeof(out->broadcast)
    );
  if (tb[IFLA_TXQLEN]) memcpy(&out->txq_len, RTA_DATA(tb[IFLA_TXQLEN]), sizeof(out->txq_len));
  if (tb[IFLA_GROUP]) memcpy(&out->group, RTA_DATA(tb[IFLA_GROUP]), sizeof(out->group));
  if (tb[IFLA_MASTER]) memcpy(&out->master_if, RTA_DATA(tb[IFLA_MASTER]), sizeof(out->master_if));
  if (tb[IFLA_LINK]) {
    memcpy(&out->link_if, RTA_DATA(tb[IFLA_LINK]), sizeof(out->link_if));
    out->link_present = 1;
  }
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
  if (info->addr_n == info->addr_cap) {
    int                    cap   = info->addr_cap ? info->addr_cap * 2 : 8;
    struct rtnl_addr_info *grown = realloc(info->addrs, sizeof(*grown) * (size_t)cap);
    if (!grown) {
      ctx->failed = 1;
      return -1;
    }
    info->addrs    = grown;
    info->addr_cap = cap;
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

static void links_ctx_free(struct links_ctx *ctx) {
  for (int i = 0; i < ctx->n; i++) free(ctx->arr[i].addrs);
  free(ctx->arr);
  ctx->arr = NULL;
  ctx->n = ctx->cap = 0;
}

void rtnl_link_info_release(struct rtnl_link_info *info) {
  free(info->addrs);
  info->addrs    = NULL;
  info->addr_n   = 0;
  info->addr_cap = 0;
}

int rtnl_link_query(const char *ifname, struct rtnl_link_info *out) {
  struct links_ctx ctx;
  unsigned         ifindex = if_nametoindex(ifname);
  int              rc;

  if (!ifindex) return -1;
  rc = dump_links_addrs((int)ifindex, &ctx);
  if (rc == 0 && ctx.n > 0) {
    *out             = ctx.arr[0];
    ctx.arr[0].addrs = NULL; // ownership moves to out
  } else {
    memset(out, 0, sizeof(*out));
  }
  links_ctx_free(&ctx);
  return rc;
}

int rtnl_links_query(int (*on_link)(const struct rtnl_link_info *info, void *ud), void *ud) {
  struct links_ctx ctx;
  int              rc = dump_links_addrs(0, &ctx);

  if (ctx.failed) rc = -1;
  for (int i = 0; rc == 0 && i < ctx.n; i++) {
    if (on_link(&ctx.arr[i], ud) != 0) rc = -1;
  }
  links_ctx_free(&ctx);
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

// iproute2 iputil set; "nowher" kept short as upstream does
int rtnl_scope_val(const char *arg, int *out) {
  static const struct {
    const char *name;
    int         val;
  } tab[] = {
    {"global", RT_SCOPE_UNIVERSE},
    {"universe", RT_SCOPE_UNIVERSE},
    {"site", RT_SCOPE_SITE},
    {"link", RT_SCOPE_LINK},
    {"host", RT_SCOPE_HOST},
    {"nowher", RT_SCOPE_NOWHERE},
  };
  char         *end;
  unsigned long v;
  for (size_t i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
    if (!strcmp(arg, tab[i].name)) {
      *out = tab[i].val;
      return 0;
    }
  }
  v = strtoul(arg, &end, 0);
  if (end == arg || *end || v > 255) return -1;
  *out = (int)v;
  return 0;
}

int rtnl_addr_add_inet(
  const char *ifname,
  const char *address,
  const char *netmask,
  const char *broadcast,
  const char *peer,
  int         scope
) {
  unsigned             ifindex = if_nametoindex(ifname);
  int                  family, prefixlen;
  unsigned char        addr[16];
  unsigned char        peer_raw[16];
  unsigned char        bcast_raw[16];
  int                  tmp_family, tmp_len;
  const unsigned char *peer_ptr  = NULL;
  const unsigned char *bcast_ptr = NULL;
  char                 buf[NL_BUFSZ];
  struct nlmsghdr     *nh = (struct nlmsghdr *)buf;
  struct ifaddrmsg    *ifa;

  if (!ifindex) {
    errno = ENODEV;
    return -1;
  }
  if (parse_addr(address, netmask, &family, addr, &prefixlen) != 0) return -1;
  if (peer) {
    if (parse_addr(peer, NULL, &tmp_family, peer_raw, &tmp_len) != 0 || tmp_family != family) {
      errno = EINVAL;
      return -1;
    }
    peer_ptr = peer_raw;
    // peer drives ifa_prefixlen; bare peer = family max (iproute2 ipaddr_modify)
    prefixlen = tmp_len;
  }
  if (broadcast) {
    if (parse_addr(broadcast, NULL, &tmp_family, bcast_raw, &tmp_len) != 0 || tmp_family != family) {
      errno = EINVAL;
      return -1;
    }
    bcast_ptr = bcast_raw;
  }
  int alen = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }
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
  addattr_l(nh, sizeof(buf), IFA_ADDRESS, peer_ptr ? peer_ptr : addr, alen);
  if (bcast_ptr) addattr_l(nh, sizeof(buf), IFA_BROADCAST, bcast_ptr, alen);
  return rtnl_talk(nh);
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
  alen = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }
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
  alen = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }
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
  if ((alen = rtnl_addr_family_len(rec->family)) < 0) return; // foreign family: empty rec, walker skips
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
  alen = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }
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
    if (req->via) return RT_SCOPE_UNIVERSE;
    for (int i = 0; i < req->nh_n; i++) {
      if (req->nh[i].via) return RT_SCOPE_UNIVERSE;
    }
    return RT_SCOPE_LINK;
  default:
    return RT_SCOPE_UNIVERSE;
  }
}

// how: 0 add, 1 replace, 2 change, 3 del
// appends an RTA_MULTIPATH attribute: consecutive rtnexthop records, each
// aligned, carrying RTA_GATEWAY or RTA_VIA
static int route_multipath_attr(struct nlmsghdr *nh, int maxlen, const struct rtnl_route_req *req) {
  char              mp[NL_BUFSZ];
  struct rtattr    *rta = (struct rtattr *)mp;
  struct rtnexthop *rtnh;
  int               fam = req->family;

  rta->rta_type = RTA_MULTIPATH;
  rta->rta_len  = RTA_LENGTH(0);
  rtnh          = (struct rtnexthop *)RTA_DATA(rta);

  for (int i = 0; i < req->nh_n; i++) {
    const struct rtnl_route_nh *n = &req->nh[i];
    unsigned char               abytes[16];
    unsigned                    idx = 0;
    int                         af  = fam, pl, alen;

    memset(rtnh, 0, sizeof(*rtnh));
    rtnh->rtnh_len = sizeof(*rtnh);
    if (n->dev) {
      idx = if_nametoindex(n->dev);
      if (!idx) return -1;
    }
    rtnh->rtnh_ifindex = (short)idx;
    rtnh->rtnh_hops    = (unsigned char)(n->weight > 0 ? n->weight - 1 : 0);
    if (n->onlink) rtnh->rtnh_flags |= RTNH_F_ONLINK;

    if (n->via) {
      if (parse_addr(n->via, NULL, &af, abytes, &pl) != 0) {
        errno = EINVAL;
        return -1;
      }
      if (n->via_family && n->via_family != af) {
        errno = EINVAL;
        return -1;
      }
      alen = rtnl_addr_family_len(af);
      if (alen < 0) {
        errno = EAFNOSUPPORT;
        return -1;
      }
      if (af == fam) {
        struct rtattr *a = (struct rtattr *)(((char *)rtnh) + RTA_ALIGN(rtnh->rtnh_len));
        a->rta_type      = RTA_GATEWAY;
        a->rta_len       = RTA_LENGTH(alen);
        memcpy(RTA_DATA(a), abytes, alen);
        rtnh->rtnh_len += RTA_LENGTH(alen);
      } else {
        struct rtattr *a = (struct rtattr *)(((char *)rtnh) + RTA_ALIGN(rtnh->rtnh_len));
        unsigned short v = (unsigned short)af;
        a->rta_type      = RTA_VIA;
        a->rta_len       = RTA_LENGTH(alen + 2);
        memcpy(RTA_DATA(a), &v, sizeof(v));
        memcpy((char *)RTA_DATA(a) + 2, abytes, alen);
        rtnh->rtnh_len += RTA_LENGTH(alen + 2);
      }
    }
    rta->rta_len += NLMSG_ALIGN(rtnh->rtnh_len);
    rtnh = (struct rtnexthop *)(((char *)rtnh) + NLMSG_ALIGN(rtnh->rtnh_len));
  }
  return addattr_l(nh, maxlen, RTA_MULTIPATH, RTA_DATA(rta), RTA_PAYLOAD(rta));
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
  int              via_via = 0; // via needs RTA_VIA (cross-family)
  int              vfam    = 0;

  if (family != AF_INET && family != AF_INET6) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  alen = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }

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
    if (parse_addr(req->via, NULL, &f, gw, &pl) != 0) {
      errno = EINVAL;
      return -1;
    }
    if (req->via_family && req->via_family != f) {
      errno = EINVAL;
      return -1;
    }
    if (f != family) {
      if (!req->via_family) {
        errno = EINVAL; // implicit cross-family gateway is rejected
        return -1;
      }
      via_via = 1;
      vfam    = f;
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
  if (req->nh_n > RTNL_MAX_NH) {
    errno = EINVAL;
    return -1;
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
  if (req->nh_n > 0) {
    if (route_multipath_attr(nh, sizeof(buf), req) != 0) return -1;
  } else {
    if (req->via && via_via) {
      unsigned short vf   = (unsigned short)vfam;
      int            vlen = rtnl_addr_family_len(vfam);
      if (vlen < 0) {
        errno = EAFNOSUPPORT;
        return -1;
      }
      char vb[2 + 16];
      memcpy(vb, &vf, sizeof(vf));
      memcpy(vb + 2, gw, (size_t)vlen);
      addattr_l(nh, sizeof(buf), RTA_VIA, vb, vlen + 2);
    } else if (req->via) {
      addattr_l(nh, sizeof(buf), RTA_GATEWAY, gw, alen);
    }
    if (ifindex) addattr_l(nh, sizeof(buf), RTA_OIF, &ifindex, sizeof(ifindex));
    if (req->src) addattr_l(nh, sizeof(buf), RTA_PREFSRC, src, alen);
  }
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

// RTA_VIA payload: [u16 family][address]
static void rta_via_to_text(struct rtattr *rta, char *out, size_t len, int *family) {
  int n = (int)RTA_PAYLOAD(rta);

  out[0]  = '\0';
  *family = 0;
  if (n < 2) return;
  unsigned short fam;
  memcpy(&fam, RTA_DATA(rta), sizeof(fam));
  if ((fam == AF_INET && n < 6) || (fam == AF_INET6 && n < 18)) return;
  addr_to_text((int)fam, (const unsigned char *)RTA_DATA(rta) + 2, out, len);
  *family = (int)fam;
}

static int route_rec_from_msg(struct nlmsghdr *nlh, struct rtnl_route_rec *rec) {
  struct rtmsg  *rtm = NLMSG_DATA(nlh);
  struct rtattr *tb[RTA_MAX + 1];
  int            len = (int)(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*rtm)));
  int            alen;

  memset(rec, 0, sizeof(*rec));
  rec->metric = -1;
  rec->pref   = -1;
  rec->uid    = -1;
  if (len < 0) return 0;
  parse_rtattr(tb, RTA_MAX, RTM_RTA(rtm), len);

  rec->family  = rtm->rtm_family;
  rec->type    = rtm->rtm_type;
  rec->proto   = rtm->rtm_protocol;
  rec->scope   = rtm->rtm_scope;
  rec->flags   = rtm->rtm_flags;
  rec->dst_len = rtm->rtm_dst_len;
  rec->src_len = rtm->rtm_src_len;
  rec->table   = route_table_of_msg(rtm, tb);
  alen         = rtnl_addr_family_len(rec->family);
  if (alen < 0) alen = 0; // dump record: unknown family renders no addresses

  if (alen) {
    if (tb[RTA_DST]) addr_to_text(rec->family, RTA_DATA(tb[RTA_DST]), rec->dst, sizeof(rec->dst));
    if (tb[RTA_SRC]) addr_to_text(rec->family, RTA_DATA(tb[RTA_SRC]), rec->from, sizeof(rec->from));
    if (tb[RTA_GATEWAY]) addr_to_text(rec->family, RTA_DATA(tb[RTA_GATEWAY]), rec->gateway, sizeof(rec->gateway));
    if (tb[RTA_PREFSRC]) addr_to_text(rec->family, RTA_DATA(tb[RTA_PREFSRC]), rec->prefsrc, sizeof(rec->prefsrc));
  }
  if (tb[RTA_VIA]) rta_via_to_text(tb[RTA_VIA], rec->gateway, sizeof(rec->gateway), &rec->gw_family);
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

    while (nlen >= (int)sizeof(*nhp)) {
      struct rtattr      *ntb[RTA_MAX + 1];
      struct rtnl_nh_rec *out;

      if (rec->nh_n == rec->nh_cap) {
        int                 cap   = rec->nh_cap ? rec->nh_cap * 2 : 4;
        struct rtnl_nh_rec *grown = realloc(rec->nh, sizeof(*grown) * (size_t)cap);
        if (!grown) {
          log_error("rtnl: route nexthop alloc failed");
          return -1;
        }
        rec->nh     = grown;
        rec->nh_cap = cap;
      }
      out = &rec->nh[rec->nh_n];

      if (nhp->rtnh_len > nlen) break;
      parse_rtattr(ntb, RTA_MAX, RTNH_DATA(nhp), nhp->rtnh_len - (int)sizeof(*nhp));
      if (alen && ntb[RTA_GATEWAY])
        addr_to_text(rec->family, RTA_DATA(ntb[RTA_GATEWAY]), out->gateway, sizeof(out->gateway));
      if (ntb[RTA_VIA]) rta_via_to_text(ntb[RTA_VIA], out->gateway, sizeof(out->gateway), &out->gw_family);
      out->oif    = nhp->rtnh_ifindex;
      out->weight = (unsigned int)nhp->rtnh_hops + 1;
      out->onlink = (nhp->rtnh_flags & RTNH_F_ONLINK) ? 1 : 0;
      rec->nh_n++;
      nlen -= NLMSG_ALIGN(nhp->rtnh_len);
      nhp = RTNH_NEXT(nhp);
    }
  }
  return 0;
}

struct route_walk {
  int (*cb)(const struct rtnl_route_rec *, void *);
  void *ud;
  int   single; // stop after the first route (route get)
};

static int route_walk_msg(struct nlmsghdr *nlh, void *ud) {
  struct route_walk    *walk = ud;
  struct rtnl_route_rec rec;
  int                   rc;

  if (nlh->nlmsg_type != RTM_NEWROUTE) return 0;
  if (route_rec_from_msg(nlh, &rec) != 0) {
    free(rec.nh);
    return -1;
  }
  rc = walk->cb(&rec, walk->ud);
  free(rec.nh);
  if (walk->single) return rc != 0 ? rc : 1;
  return rc;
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
  alen   = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }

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
  alen = rtnl_addr_family_len(f);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }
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

// ---------------------------------------------------------------------------
// Policy routing rules.

static void rule_rec_from_msg(struct nlmsghdr *h, struct rtnl_rule_rec *rec) {
  struct fib_rule_hdr *frh = NLMSG_DATA(h);
  struct rtattr       *tb[FRA_MAX + 1];
  int                  len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*frh)));
  int                  alen;

  memset(rec, 0, sizeof(*rec));
  rec->proto       = -1;
  rec->goto_target = -1;
  if (len < 0) return;
  parse_rtattr(tb, FRA_MAX, RTM_RTA(frh), len);

  rec->family  = frh->family;
  rec->action  = frh->action;
  rec->flags   = frh->flags;
  rec->src_len = frh->src_len;
  rec->dst_len = frh->dst_len;
  rec->table   = frh->table;
  alen         = rtnl_addr_family_len(rec->family);
  if (alen < 0) alen = 0; // dump record: unknown family renders no addresses
  if (alen && tb[FRA_SRC]) addr_to_text(rec->family, RTA_DATA(tb[FRA_SRC]), rec->src, sizeof(rec->src));
  if (alen && tb[FRA_DST]) addr_to_text(rec->family, RTA_DATA(tb[FRA_DST]), rec->dst, sizeof(rec->dst));
  if (tb[FRA_PRIORITY] && RTA_PAYLOAD(tb[FRA_PRIORITY]) >= 4) memcpy(&rec->priority, RTA_DATA(tb[FRA_PRIORITY]), 4);
  if (tb[FRA_TABLE] && RTA_PAYLOAD(tb[FRA_TABLE]) >= 4) memcpy(&rec->table, RTA_DATA(tb[FRA_TABLE]), 4);
  if (tb[FRA_IIFNAME]) snprintf(rec->iif, sizeof(rec->iif), "%s", (char *)RTA_DATA(tb[FRA_IIFNAME]));
  if (tb[FRA_OIFNAME]) snprintf(rec->oif, sizeof(rec->oif), "%s", (char *)RTA_DATA(tb[FRA_OIFNAME]));
  if (tb[FRA_L3MDEV]) rec->l3mdev = (int)*(unsigned char *)RTA_DATA(tb[FRA_L3MDEV]) != 0;
  if (tb[FRA_PROTOCOL]) rec->proto = (int)*(unsigned char *)RTA_DATA(tb[FRA_PROTOCOL]);
  if (tb[FRA_GOTO] && RTA_PAYLOAD(tb[FRA_GOTO]) >= 4) {
    uint32_t g;
    memcpy(&g, RTA_DATA(tb[FRA_GOTO]), 4);
    rec->goto_target = (int)g;
  }
  if (tb[FRA_FWMARK] && RTA_PAYLOAD(tb[FRA_FWMARK]) >= 4) {
    memcpy(&rec->fwmark, RTA_DATA(tb[FRA_FWMARK]), 4);
    rec->has_fwmark = 1;
  }
  if (tb[FRA_FWMASK] && RTA_PAYLOAD(tb[FRA_FWMASK]) >= 4) {
    memcpy(&rec->fwmask, RTA_DATA(tb[FRA_FWMASK]), 4);
    rec->has_fwmask = 1;
  }
}

struct rule_walk {
  int (*cb)(const struct rtnl_rule_rec *, void *);
  void *ud;
};

static int rule_walk_msg(struct nlmsghdr *h, void *ud) {
  struct rule_walk    *w = ud;
  struct rtnl_rule_rec rec;

  if (h->nlmsg_type != RTM_NEWRULE) return 0;
  rule_rec_from_msg(h, &rec);
  return w->cb(&rec, w->ud);
}

int rtnl_rule_dump(int family, int (*on_rule)(const struct rtnl_rule_rec *, void *), void *ud) {
  struct {
    struct nlmsghdr nh;
    struct rtgenmsg gen;
  } req;
  struct rule_walk w = {on_rule, ud};
  int              fd, rc;

  memset(&req, 0, sizeof(req));
  req.nh.nlmsg_len     = NLMSG_LENGTH(sizeof(req.gen));
  req.nh.nlmsg_type    = RTM_GETRULE;
  req.nh.nlmsg_flags   = NLM_F_REQUEST | NLM_F_DUMP;
  req.nh.nlmsg_seq     = 1;
  req.gen.rtgen_family = (unsigned char)family;

  fd = rtnl_open();
  if (fd < 0) return -1;
  if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
    rc = -1;
  } else {
    rc = rtnl_read(fd, rule_walk_msg, &w);
  }
  close(fd);
  return rc;
}

static int rule_add_prefix(
  struct nlmsghdr *nh,
  int              maxlen,
  int              type,
  int              family,
  const char      *pfx,
  unsigned char   *bytebuf,
  unsigned char   *len_out
) {
  int f, pl, alen;

  if (!strcmp(pfx, "all")) {
    *len_out = 0;
    return 0;
  }
  if (parse_addr(pfx, NULL, &f, bytebuf, &pl) != 0 || f != family) {
    errno = EINVAL;
    return -1;
  }
  alen = rtnl_addr_family_len(family);
  if (alen < 0) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  if (pl < 0 || pl > alen * 8) {
    errno = EINVAL;
    return -1;
  }
  if (pl > 0) {
    // kernel wants the full address bytes, mask lives in frh
    if (addattr_l(nh, maxlen, type, bytebuf, alen) != 0) return -1;
  }
  *len_out = (unsigned char)pl;
  return 0;
}

int rtnl_rule_modify(int cmd, int flags, const struct rtnl_rule_req *req) {
  char                 buf[NL_BUFSZ];
  struct nlmsghdr     *nh = (struct nlmsghdr *)buf;
  struct fib_rule_hdr *frh;
  unsigned char        pbytes[16];
  int                  rc = 0;

  if (req->family != AF_INET && req->family != AF_INET6) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  memset(buf, 0, sizeof(buf));
  nh->nlmsg_len   = NLMSG_LENGTH(sizeof(*frh));
  nh->nlmsg_type  = cmd;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
  frh             = NLMSG_DATA(nh);
  frh->family     = (unsigned char)req->family;
  // add: default table lookup; del: UNSPEC = match only when table named
  frh->action = (unsigned char)(cmd == RTM_NEWRULE && !req->action ? FR_ACT_TO_TBL : req->action);
  if (req->invert) frh->flags |= FIB_RULE_INVERT;

  if (req->from && strcmp(req->from, "all")) {
    rc = rule_add_prefix(nh, sizeof(buf), FRA_SRC, req->family, req->from, pbytes, &frh->src_len);
  }
  if (rc == 0 && req->to && strcmp(req->to, "all")) {
    rc = rule_add_prefix(nh, sizeof(buf), FRA_DST, req->family, req->to, pbytes, &frh->dst_len);
  }
  if (rc == 0 && req->iif) addattr_l(nh, sizeof(buf), FRA_IIFNAME, req->iif, (int)strlen(req->iif) + 1);
  if (rc == 0 && req->oif) addattr_l(nh, sizeof(buf), FRA_OIFNAME, req->oif, (int)strlen(req->oif) + 1);
  if (rc == 0 && req->priority >= 0) {
    uint32_t p = (uint32_t)req->priority;
    addattr_l(nh, sizeof(buf), FRA_PRIORITY, &p, sizeof(p));
  }
  if (rc == 0 && req->has_fwmark) addattr_l(nh, sizeof(buf), FRA_FWMARK, &req->fwmark, sizeof(req->fwmark));
  if (rc == 0 && req->has_fwmask) addattr_l(nh, sizeof(buf), FRA_FWMASK, &req->fwmask, sizeof(req->fwmask));
  if (rc == 0 && req->has_table) {
    if (req->table < 256) {
      frh->table = (unsigned char)req->table;
    } else {
      frh->table = RT_TABLE_UNSPEC;
      addattr_l(nh, sizeof(buf), FRA_TABLE, &req->table, sizeof(req->table));
    }
  }
  if (rc != 0) return -1;
  return rtnl_talk_ex(nh, 0);
}

// ---------------------------------------------------------------------------
// Multicast memberships: link list from /proc/net/dev_mcast, inet/inet6 lists
// from RTM_GETMULTICAST, add/del via the SIOCADDMULTI/SIOCDELMULTI ioctls.

struct maddr_list {
  struct rtnl_maddr_rec *arr;
  int                    n, cap;
  int                    mc_users_missing;
};

static struct rtnl_maddr_rec *maddr_push(struct maddr_list *l) {
  if (l->n >= l->cap) {
    int                    c = l->cap ? l->cap * 2 : 64;
    struct rtnl_maddr_rec *g = realloc(l->arr, sizeof(*g) * (size_t)c);
    if (!g) return NULL;
    l->arr = g;
    l->cap = c;
  }
  memset(&l->arr[l->n], 0, sizeof(l->arr[l->n]));
  return &l->arr[l->n++];
}

static int maddr_read_dev_mcast(struct maddr_list *l) {
  FILE *fp = fopen("/proc/net/dev_mcast", "r");
  char  line[256];

  if (!fp) return 0; // same absence semantics as iproute2: no entries
  while (fgets(line, sizeof(line), fp)) {
    struct rtnl_maddr_rec *rec;
    char                   hex[64];
    int                    idx, users, st, len = 0, hlen;

    if (sscanf(line, "%d %*15s %d %d %63s", &idx, &users, &st, hex) != 4) continue;
    hlen = (int)strlen(hex);
    if (hlen % 2 || hlen / 2 > RTNL_MADDR_MAXLEN) continue;
    rec = maddr_push(l);
    if (!rec) goto fail;
    rec->family  = AF_PACKET;
    rec->ifindex = (unsigned int)idx;
    rec->users   = (unsigned int)users;
    rec->st      = st;
    for (const char *p = hex; *p; p += 2) {
      unsigned v;
      char     b3[3] = {p[0], p[1], '\0'};
      if (sscanf(b3, "%02x", &v) != 1) break;
      rec->addr[len++] = (unsigned char)v;
    }
    rec->bytelen = len;
  }
  fclose(fp);
  return 0;
fail:
  fclose(fp);
  return -1;
}

// /proc/net/igmp: "idx name :" device lines, "\t<be32 hex> <users> ..." groups
static int maddr_read_igmp(struct maddr_list *l) {
  FILE *fp = fopen("/proc/net/igmp", "r");
  char  line[256];
  int   idx = 0;

  if (!fp) return 0;
  if (!fgets(line, sizeof(line), fp)) {
    fclose(fp);
    return 0;
  } // column header
  while (fgets(line, sizeof(line), fp)) {
    struct rtnl_maddr_rec *rec;
    uint32_t               word  = 0;
    int                    users = 0;

    if (line[0] != '\t') {
      char name[64];
      if (sscanf(line, "%d %63s", &idx, name) != 2) idx = 0;
      continue;
    }
    if (sscanf(line, "%8x%d", &word, &users) != 2 || !idx) continue;
    rec = maddr_push(l);
    if (!rec) goto fail;
    rec->family  = AF_INET;
    rec->ifindex = (unsigned int)idx;
    rec->bytelen = 4;
    memcpy(rec->addr, &word, 4);
    rec->users = (unsigned int)users;
  }
  fclose(fp);
  return 0;
fail:
  fclose(fp);
  return -1;
}

// /proc/net/igmp6: "idx name <16-byte hex> users flags dev_if"
static int maddr_read_igmp6(struct maddr_list *l) {
  FILE *fp = fopen("/proc/net/igmp6", "r");
  char  line[256];

  if (!fp) return 0;
  while (fgets(line, sizeof(line), fp)) {
    struct rtnl_maddr_rec *rec;
    char                   name[64], hex[64];
    int                    idx, users, len = 0;

    if (sscanf(line, "%d %63s %63s %d", &idx, name, hex, &users) != 4) continue;
    if (strlen(hex) != 32) continue;
    rec = maddr_push(l);
    if (!rec) goto fail;
    rec->family  = AF_INET6;
    rec->ifindex = (unsigned int)idx;
    rec->users   = (unsigned int)users;
    for (int i = 0; i < 16; i++) {
      unsigned v;
      char     b3[3] = {hex[i * 2], hex[i * 2 + 1], '\0'};
      if (sscanf(b3, "%02x", &v) != 1) break;
      rec->addr[len++] = (unsigned char)v;
    }
    if (len != 16) {
      l->n--; // unparsable line: drop the pushed record
      continue;
    }
    rec->bytelen = len;
  }
  fclose(fp);
  return 0;
fail:
  fclose(fp);
  return -1;
}

static int maddr_mc_walk_msg(struct nlmsghdr *h, void *ud) {
  struct maddr_list *l   = ud;
  struct ifaddrmsg  *ifa = NLMSG_DATA(h);
  // IFA_MC_USERS (13) is beyond IFA_MAX in some uapi headers
  struct rtattr         *tb[IFA_MC_USERS + 1];
  int                    len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*ifa)));
  struct rtnl_maddr_rec *rec;

  if (h->nlmsg_type != RTM_GETMULTICAST) return 0;
  if (len < 0) return 0;
  parse_rtattr(tb, IFA_MC_USERS, IFA_RTA(ifa), len);
  if (!tb[IFA_MULTICAST] || (int)RTA_PAYLOAD(tb[IFA_MULTICAST]) > RTNL_MADDR_MAXLEN) return 0;
  rec = maddr_push(l);
  if (!rec) return -1;
  rec->family  = ifa->ifa_family;
  rec->ifindex = (unsigned int)ifa->ifa_index;
  rec->bytelen = (int)RTA_PAYLOAD(tb[IFA_MULTICAST]);
  memcpy(rec->addr, RTA_DATA(tb[IFA_MULTICAST]), (size_t)rec->bytelen);
  if (tb[IFA_MC_USERS] && RTA_PAYLOAD(tb[IFA_MC_USERS]) >= 4)
    memcpy(&rec->users, RTA_DATA(tb[IFA_MC_USERS]), 4);
  else
    l->mc_users_missing = 1;
  return 0;
}

static int maddr_dump_family(int family, struct maddr_list *l) {
  struct {
    struct nlmsghdr nh;
    struct rtgenmsg gen;
  } req;
  int fd, rc;

  memset(&req, 0, sizeof(req));
  req.nh.nlmsg_len     = NLMSG_LENGTH(sizeof(req.gen));
  req.nh.nlmsg_type    = RTM_GETMULTICAST;
  req.nh.nlmsg_flags   = NLM_F_REQUEST | NLM_F_DUMP;
  req.nh.nlmsg_seq     = 1;
  req.gen.rtgen_family = (unsigned char)family;

  fd = rtnl_open();
  if (fd < 0) return -1;
  if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
    rc = -1;
  } else {
    rc = rtnl_read(fd, maddr_mc_walk_msg, l);
  }
  close(fd);
  return rc;
}

int rtnl_maddr_dump(int family, int (*on_maddr)(const struct rtnl_maddr_rec *, void *), void *ud) {
  struct maddr_list l  = {NULL, 0, 0, 0};
  int               rc = 0;

  if (family == AF_UNSPEC || family == AF_PACKET) {
    if (maddr_read_dev_mcast(&l) != 0) {
      rc = -1;
      goto out;
    }
  }
  if (family == AF_UNSPEC || family == AF_INET) {
    int before         = l.n;
    l.mc_users_missing = 0;
    // no IFA_MC_USERS in this kernel: procfs instead, like iproute2
    if (maddr_dump_family(AF_INET, &l) != 0 || l.mc_users_missing) {
      l.n = before;
      if (maddr_read_igmp(&l) != 0) {
        rc = -1;
        goto out;
      }
    }
  }
  if (family == AF_UNSPEC || family == AF_INET6) {
    int before         = l.n;
    l.mc_users_missing = 0;
    if (maddr_dump_family(AF_INET6, &l) != 0 || l.mc_users_missing) {
      l.n = before;
      if (maddr_read_igmp6(&l) != 0) {
        rc = -1;
        goto out;
      }
    }
  }

  // stable sort by ifindex (insertion order already groups packet/inet/inet6)
  for (int i = 1; i < l.n; i++) {
    struct rtnl_maddr_rec tmp = l.arr[i];
    int                   j   = i;
    while (j > 0 && l.arr[j - 1].ifindex > tmp.ifindex) {
      l.arr[j] = l.arr[j - 1];
      j--;
    }
    l.arr[j] = tmp;
  }
  for (int i = 0; i < l.n; i++) {
    if (on_maddr(&l.arr[i], ud) != 0) {
      rc = -1;
      break;
    }
  }
out:
  free(l.arr);
  return rc;
}

int rtnl_maddr_modify(int join, int family, const char *dev, const char *hwaddr) {
  struct ifreq  ifr;
  unsigned char hw[32];
  int           fd, rc, len = 0;
  int           cmd = join ? SIOCADDMULTI : SIOCDELMULTI;

  if (family != AF_INET && family != AF_INET6 && family != AF_PACKET) family = AF_INET;
  memset(&ifr, 0, sizeof(ifr));
  if (lladdr_parse(hwaddr, hw, sizeof(hw), &len) != 0) {
    errno = EINVAL;
    return -1;
  }
  if (len != 6 || len > (int)sizeof(ifr.ifr_hwaddr.sa_data)) {
    errno = EINVAL;
    return -1;
  }
  memcpy(ifr.ifr_hwaddr.sa_data, hw, (size_t)len);
  if (snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", dev) >= (int)sizeof(ifr.ifr_name)) {
    errno = EINVAL;
    return -1;
  }

  fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  rc = ioctl(fd, cmd, &ifr);
  if (rc != 0) rc = -1;
  close(fd);
  return rc;
}
