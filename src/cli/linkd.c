#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#include "cofyc/argparse.h"
#include "finwo/sched-sem.h"
#include "finwo/scheduler.h"
#include "rxi/log.h"

#include "config/daemon.h"
#include "config/ifaces.h"
#include "ctl.h"
#include "dhcp.h"
#include "netlink/netlink.h"
#include "cli/registry.h"

static const char *const usage[] = {
  __NAME " [options]",
  __NAME " --help",
  NULL,
};

#define STACK_MIRROR   (136 * 1024)
#define STACK_CONTROL  (8 * 1024)
#define STACK_CONN     (176 * 1024)
#define STACK_DHCP     (8 * 1024)
#define STACK_SIGNAL   (8 * 1024)

#define MIRROR_WAIT_MS 30000
// conn slots: linked list of stable nodes (a task's udata points into its
// node); count = concurrent control clients, no fixed cap; dead slots reused
struct conn_slot {
  sched_task_t     *task;
  int               fd;
  struct conn_slot *next;
};

static struct conn_slot *conns;

static struct {
  int                   nl_fd;
  int                   resync_interval;
  int                   sig_pipe[2];
  int                   ctl_ok;
  int                   fatal;
  volatile sig_atomic_t stop;
  sched_task_t         *mirror;
  sched_task_t         *control;
  sched_task_t         *dhcp;
  sched_task_t         *signal;
} dm;

static FILE *log_file;
static char *log_path;

static void logfile_callback(log_Event *ev) {
  if (log_file) {
    char buf[64];
    buf[strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", ev->time)] = '\0';
    fprintf(log_file, "%s %-5s %s:%d: ", buf, log_level_string(ev->level), ev->file, ev->line);
    vfprintf(log_file, ev->fmt, ev->ap);
    fprintf(log_file, "\n");
    fflush(log_file);
  }
}

static void logfile_reopen(void) {
  if (log_path && log_file) {
    fclose(log_file);
    log_file = fopen(log_path, "a");
  }
}

static void signal_handler(int sig) {
  int  saved = errno;
  char c     = (char)sig;
  if (write(dm.sig_pipe[1], &c, 1) < 0) {
  }
  errno = saved;
}

static void daemon_stop(void) {
  struct conn_slot *slot, *next;

  dm.stop = 1;
  dhcp_stop_all();
  sched_remove(dm.mirror);
  sched_remove(dm.control);
  sched_remove(dm.dhcp);
  sched_remove(dm.signal);
  dm.mirror = dm.control = dm.dhcp = dm.signal = NULL;
  for (slot = conns; slot; slot = next) {
    next = slot->next;
    sched_remove(slot->task);
    if (slot->fd >= 0) close(slot->fd);
    free(slot);
  }
  conns = NULL;
}

static int ready_publish(const char *path) {
  char  tmp[1024];
  FILE *fd;

  if (!path || !*path) return 0;
  snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
  fd = fopen(tmp, "w");
  if (!fd) {
    log_error("ready-file %s: %s", tmp, strerror(errno));
    return -1;
  }
  fprintf(fd, "%d\n", (int)getpid());
  fclose(fd);
  if (rename(tmp, path) != 0) {
    log_error("ready-file rename: %s", strerror(errno));
    unlink(tmp);
    return -1;
  }
  return 0;
}

static void ready_remove(const char *path) {
  if (!path || !*path) return;
  unlink(path);
}

static long elapsed_ms(const struct timespec *a, const struct timespec *b) {
  return (b->tv_sec - a->tv_sec) * 1000L + (b->tv_nsec - a->tv_nsec) / 1000000L;
}

static void task_mirror(void *udata) {
  int             fd = dm.nl_fd;
  struct timespec last_resync;

  (void)udata;
  clock_gettime(CLOCK_MONOTONIC, &last_resync);

  while (!dm.stop) {
    struct timespec now;
    struct pollfd   pfd     = {.fd = fd, .events = POLLIN, .revents = 0};
    long            wait_ms = MIRROR_WAIT_MS;
    int             n, r;

    clock_gettime(CLOCK_MONOTONIC, &now);
    if (dm.resync_interval > 0) {
      long remain = dm.resync_interval * 1000L - elapsed_ms(&last_resync, &now);
      if (remain <= 0) {
        if (nl_resync(fd) != 0) {
          log_warn("netlink: periodic resync failed, retrying once");
          if (nl_resync(fd) != 0) log_error("netlink: periodic resync retry failed");
        }
        clock_gettime(CLOCK_MONOTONIC, &last_resync);
        continue;
      }
      if (remain < wait_ms) wait_ms = remain;
    }

    n = sched_fd_set_await(&pfd, 1, (int)wait_ms);
    if (n < 0 || dm.stop) break;
    if (n == 0 || !(pfd.revents & POLLIN)) continue;

    r = nl_events_drain(fd);
    if (r < 0) {
      dm.fatal = 1;
      daemon_stop();
      break;
    }
    if (r == 1) clock_gettime(CLOCK_MONOTONIC, &last_resync);
  }
}

static void task_conn(void *udata) {
  struct conn_slot *s = udata;
  ctl_serve(s->fd);
  s->task = NULL;
  s->fd   = -1;
}

static void conn_spawn(int fd) {
  struct conn_slot *slot;
  struct sched_opts opts;
  sched_task_t     *new_task;

  for (slot = conns; slot; slot = slot->next) {
    if (!slot->task) break;
  }
  if (!slot) {
    slot = calloc(1, sizeof(*slot));
    if (!slot) {
      log_error("ctl: conn slot alloc failed, dropping");
      close(fd);
      return;
    }
    slot->fd   = -1;
    slot->next = conns;
    conns      = slot;
  }
  opts.stack_size = STACK_CONN;
  opts.udata      = slot;
  new_task        = sched_create(task_conn, &opts);
  if (!new_task) {
    log_error("ctl: task spawn failed");
    close(fd);
    return;
  }
  slot->task = new_task;
  slot->fd   = fd;
}

static void task_control(void *udata) {
  (void)udata;
  while (!dm.stop) {
    struct pollfd pfd = {.fd = ctl_listener_fd(), .events = POLLIN, .revents = 0};
    int           fd;
    if (sched_fd_set_await(&pfd, 1, -1) <= 0) break;
    if (!(pfd.revents & POLLIN)) continue;
    if (dm.stop) break;
    fd = ctl_accept();
    if (fd >= 0) conn_spawn(fd);
  }
}

static void task_dhcp(void *udata) {
  (void)udata;
  while (!dm.stop) {
    if (sched_sem_await(dhcp_sem()) != 0) break;
    dhcp_reap();
  }
}

static void task_signal(void *udata) {
  (void)udata;
  while (!dm.stop) {
    char c;
    if (sched_fd_await(dm.sig_pipe[0], POLLIN) != 0) break;
    while (read(dm.sig_pipe[0], &c, 1) == 1) {
      if (c == SIGHUP)
        logfile_reopen();
      else
        daemon_stop();
    }
  }
}

static sched_task_t *task_spawn(sched_task_fn fn, void *udata, size_t stack, const char *name) {
  struct sched_opts opts;
  sched_task_t     *t;

  opts.stack_size = stack;
  opts.udata      = udata;
  t               = sched_create(fn, &opts);
  if (!t) {
    log_error("sched: %s task spawn failed", name);
    return NULL;
  }
  return t;
}

static int main_linkd(int argc, const char **argv) {
  char       *config_path        = NULL;
  static char loglevel_default[] = "info";
  static char ready_default[]    = "";
  char       *loglevel           = loglevel_default;
  char       *logfile_path       = NULL;
  char       *ready_file         = ready_default;
  int         nl_fd;

  struct argparse_option options[] = {
    OPT_HELP(),
    OPT_STRING('c', "config", &config_path, "Configuration file (default: " LINKD_CONFIG_PATH ")", NULL, 0, 0),
    OPT_STRING(
      'v',
      "verbosity",
      &loglevel,
      "log verbosity: fatal,error,warn,info,debug,trace (default: info)",
      NULL,
      0,
      0
    ),
    OPT_STRING(0, "log", &logfile_path, "also write log to file (SIGHUP reopens for logrotate)", NULL, 0, 0),
    OPT_INTEGER(
      0,
      "resync-interval",
      &dm.resync_interval,
      "seconds between full resyncs (0 disables timer)",
      NULL,
      0,
      0
    ),
    OPT_STRING(
      0,
      "ready-file",
      &ready_file,
      "readiness file to publish after initial resync (empty disables)",
      NULL,
      0,
      0
    ),
    OPT_END(),
  };

  daemon_cfg_register();
  ifaces_register();

  struct argparse argparse;

  argparse_init(&argparse, options, usage, 0);
  argparse_describe(
    &argparse,
    NULL,
    "\n" __NAME " programs the interface layer from /etc/network/interfaces.\n"
    "Built for target " __TARGET ".\n"
  );
  argc = argparse_parse(&argparse, argc, argv);

  int level = LOG_INFO;
  if (0) {
    (void)0;
  } else if (!strcasecmp(loglevel, "trace")) {
    level = LOG_TRACE;
  } else if (!strcasecmp(loglevel, "debug")) {
    level = LOG_DEBUG;
  } else if (!strcasecmp(loglevel, "info")) {
    level = LOG_INFO;
  } else if (!strcasecmp(loglevel, "warn")) {
    level = LOG_WARN;
  } else if (!strcasecmp(loglevel, "error")) {
    level = LOG_ERROR;
  } else if (!strcasecmp(loglevel, "fatal")) {
    level = LOG_FATAL;
  } else {
    fprintf(stderr, "Unknown log level: %s\n", loglevel);
    return 1;
  }
  log_set_level(level);
  setvbuf(stderr, NULL, _IOLBF, 0);

  log_file = NULL;
  log_path = NULL;

  if (logfile_path && logfile_path[0]) {
    log_path = strdup(logfile_path);
    log_file = fopen(log_path, "a");
    if (log_file) {
      log_add_callback(logfile_callback, log_path, level);
    } else {
      fprintf(stderr, "Could not open log file: %s\n", logfile_path);
      free(log_path);
      log_path = NULL;
    }
  }

  if (dm.resync_interval < 0) {
    log_error("--resync-interval must be >= 0");
    return 1;
  }

  dm.sig_pipe[0] = dm.sig_pipe[1] = -1;
  if (pipe2(dm.sig_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
    log_error("pipe2: %s", strerror(errno));
    return 1;
  }
  signal(SIGHUP, signal_handler);
  signal(SIGINT, signal_handler);
  signal(SIGTERM, signal_handler);
  signal(SIGPIPE, SIG_IGN);

  if (daemon_cfg_load(config_path) < 0) {
    return 1;
  }
  const struct linkd_daemon_cfg *dcfg = daemon_cfg();

  if (load_namespace("interfaces", dcfg->iface, dcfg->iface_n) < 0) {
    return 1;
  }
  {
    int n = 0;
    for (struct linkd_iface *c = ifaces_list(); c; c = c->next) n++;
    log_info("main: loaded %d interfaces", n);
    for (struct linkd_iface *c = ifaces_list(); c; c = c->next) {
      log_info(
        "main: iface %s method %s auto %d addrs %s",
        c->name,
        c->method ? c->method : "(null)",
        c->auto_flag,
        c->addrs ? c->addrs->address : "(none)"
      );
    }
  }

  nl_fd = nl_open();
  if (nl_fd < 0) {
    ifaces_free();
    return 1;
  }
  if (nl_resync(nl_fd) != 0) {
    log_fatal("netlink: initial dump failed");
    close(nl_fd);
    ifaces_free();
    return 1;
  }

  nl_apply_configured();

  if (nl_resync(nl_fd) != 0) {
    log_fatal("netlink: initial resync failed");
    close(nl_fd);
    ifaces_free();
    return 1;
  }

  if (ready_file && *ready_file) {
    if (ready_publish(ready_file) != 0) {
      close(nl_fd);
      ifaces_free();
      return 1;
    }
    log_info("ready: published %s", ready_file);
  }

  if (ctl_init(config_path) != 0) {
    log_warn("ctl: init failed, reload will not be available");
  } else {
    dm.ctl_ok = 1;
  }

  sched_init();
  dm.nl_fd  = nl_fd;
  dm.mirror = task_spawn(task_mirror, NULL, STACK_MIRROR, "mirror");
  if (dm.ctl_ok) dm.control = task_spawn(task_control, NULL, STACK_CONTROL, "control");
  dm.dhcp   = task_spawn(task_dhcp, NULL, STACK_DHCP, "dhcp");
  dm.signal = task_spawn(task_signal, NULL, STACK_SIGNAL, "signal");
  if (!dm.mirror || (dm.ctl_ok && !dm.control) || !dm.dhcp || !dm.signal) {
    dm.fatal = 1;
    daemon_stop();
  }

  sched_main();

  close(nl_fd);
  ctl_fini();
  ready_remove(ready_file);
  dhcp_stop_all();
  ifaces_free();
  close(dm.sig_pipe[0]);
  close(dm.sig_pipe[1]);

  if (log_file) fclose(log_file);
  free(log_path);

  return dm.fatal ? 1 : 0;
}

__attribute__((constructor)) static void register_linkd(void) {
  cli_register("linkd", main_linkd);
}

#ifdef __cplusplus
} // extern "C"
#endif
