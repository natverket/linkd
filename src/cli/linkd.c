#define _GNU_SOURCE

#include <signal.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#include "cofyc/argparse.h"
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

static FILE *log_file;
static char *log_path;
static volatile sig_atomic_t sighup_received;

static void logfile_callback(log_Event *ev) {
  if (sighup_received) {
    sighup_received = 0;
    if (log_path && log_file) {
      fclose(log_file);
      log_file = fopen(log_path, "a");
    }
  }
  if (log_file) {
    char buf[64];
    buf[strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", ev->time)] = '\0';
    fprintf(log_file, "%s %-5s %s:%d: ", buf, log_level_string(ev->level), ev->file, ev->line);
    vfprintf(log_file, ev->fmt, ev->ap);
    fprintf(log_file, "\n");
    fflush(log_file);
  }
}

static void sighup_handler(int sig) {
  (void)sig;
  sighup_received = 1;
}

static void stop_handler(int sig) {
  (void)sig;
  nl_request_stop();
}

// Atomic publish: tmp + rename, no half file observed.
static int ready_publish(const char *path) {
  char tmp[1024];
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

static int main_linkd(int argc, const char **argv) {
  char *config_path = NULL;
  static char loglevel_default[] = "info";
  static char ready_default[] = "";
  char *loglevel = loglevel_default;
  char *logfile_path = NULL;
  char *ready_file = ready_default;
  int   resync_interval = 60;
  int   nl_fd = -1;
  int   rc = 0;

  struct argparse_option options[] = {
    OPT_HELP(),
    OPT_STRING('c', "config", &config_path, "Configuration file (default: " LINKD_CONFIG_PATH ")", NULL, 0, 0),
    OPT_STRING('v', "verbosity", &loglevel, "log verbosity: fatal,error,warn,info,debug,trace (default: info)", NULL, 0, 0),
    OPT_STRING(0, "log", &logfile_path, "also write log to file (SIGHUP reopens for logrotate)", NULL, 0, 0),
    OPT_INTEGER(0, "resync-interval", &resync_interval, "seconds between full resyncs (0 disables timer)", NULL, 0, 0),
    OPT_STRING(0, "ready-file", &ready_file, "readiness file to publish after initial resync (empty disables)", NULL, 0, 0),
    OPT_END(),
  };

  // Initialize components
  daemon_cfg_register();
  ifaces_register();

  struct argparse argparse;

  argparse_init(&argparse, options, usage, 0);
  argparse_describe(&argparse, NULL,
      "\n"
      __NAME " programs the interface layer from /etc/network/interfaces.\n"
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
  sighup_received = 0;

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

  if (resync_interval < 0) {
    log_error("--resync-interval must be >= 0");
    return 1;
  }

  signal(SIGHUP, sighup_handler);
  signal(SIGINT, stop_handler);
  signal(SIGTERM, stop_handler);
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
      log_info("main: iface %s method %s auto %d addrs %s", c->name, c->method ? c->method : "(null)", c->auto_flag, c->addrs ? c->addrs->address : "(none)");
    }
  }

  // Startup order is fixed: ctl -> nl_open -> apply -> resync -> ready ->
  // event loop. Downstream services gate on the ready file.
  if (ctl_init(config_path) != 0) {
    log_warn("ctl: init failed, reload will not be available");
  }

  nl_fd = nl_open();
  if (nl_fd < 0) {
    ctl_fini();
    ifaces_free();
    return 1;
  }

  // After nl_open so the resync below observes what this creates.
  nl_apply_configured();

  // Never publish readiness on partial state; the supervisor retries.
  if (nl_resync(nl_fd) != 0) {
    log_fatal("netlink: initial resync failed");
    close(nl_fd);
    ctl_fini();
    ifaces_free();
    return 1;
  }

  if (ready_file && *ready_file) {
    if (ready_publish(ready_file) != 0) {
      close(nl_fd);
      ctl_fini();
      ifaces_free();
      return 1;
    }
    log_info("ready: published %s", ready_file);
  }

  rc = nl_run(nl_fd, resync_interval);
  close(nl_fd);
  ctl_fini();

  ready_remove(ready_file);
  dhcp_stop_all();
  ifaces_free();

  if (log_file) fclose(log_file);
  free(log_path);

  return rc < 0 ? 1 : 0;
}

__attribute__((constructor))
static void register_linkd(void) {
  cli_register("linkd", main_linkd);
}

#ifdef __cplusplus
} // extern "C"
#endif
