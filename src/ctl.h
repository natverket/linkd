#ifndef __LINKD_CTL_H__
#define __LINKD_CTL_H__

#include <poll.h>

// Control socket: unix stream listener at CTL_SOCKET_PATH, file mode 0666.
// JSON-RPC 2.0 over newline-delimited messages (kgabis/parson), any number of
// requests per connection. Peer gate: CAP_NET_ADMIN, root always passes.
// Methods register from src/ctl/*.c constructors; ctl.c holds transport only.
// server/discover answers the MCP-aligned discovery result.

#define CTL_SOCKET_PATH "/var/run/linkd.sock"

// Poll fds contributed: the listener only; connections are served inline.
#define CTL_MAX_POLLFDS 1

// `config_path` is the --config argument (NULL for default); reload re-reads
// exactly what startup read.
int  ctl_init(const char *config_path);
void ctl_fini(void);

// The path ctl_init was given; method handlers read it at reload.
const char *ctl_config_path(void);

int  ctl_pollfds(struct pollfd *pfds, int max);
void ctl_dispatch(struct pollfd *pfds, int n);

#endif // __LINKD_CTL_H__
