#ifndef __LINKD_CTL_H__
#define __LINKD_CTL_H__

// Control socket: JSON-RPC 2.0 over newline-delimited messages (parson).
// Peer gate = CAP_NET_ADMIN, root always passes. Methods: src/ctl/*.c
// constructors; ctl.c is transport only.

#define CTL_SOCKET_PATH "/var/run/linkd.sock"

int  ctl_init(const char *config_path);   // NULL = default path
void ctl_fini(void);

const char *ctl_config_path(void);        // reload handlers read it here

int  ctl_listener_fd(void);
int  ctl_accept(void);                    // -1: none pending or refused
void ctl_serve(int fd);                   // owns+closes fd; sched waits

#endif // __LINKD_CTL_H__
