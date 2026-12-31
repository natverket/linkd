#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "finwo/sched-sem.h"
#include "finwo/scheduler.h"
#include "rxi/log.h"

#include "config/daemon.h"
#include "dhcp.h"

#define TOKEN     "{{interface}}"
#define TOKEN_LEN (sizeof(TOKEN) - 1)

// restart policy: three restarts at 1s/2s/4s; a client that lived >= 60s
// counts as healthy and resets the budget; admin start and stop cancel
// pending restarts
#define RESTART_MAX     3
#define RESTART_BASE_MS 1000
#define HEALTHY_MS      60000
#define STACK_RESTART   (8 * 1024)

struct dhcp_proc {
  char             *ifname;
  pid_t             pid;
  int               tries; // restarts that produced this client
  int64_t           born_ms;
  struct dhcp_proc *next;
};

struct dhcp_restart {
  char                *ifname;
  int                  tries;
  int64_t              delay_ms;
  sched_task_t        *task;
  struct dhcp_restart *next;
};

static struct dhcp_proc    *procs;
static struct dhcp_restart *restarts;

// ---------------------------------------------------------------------------

static char *render(const char *src, const char *ifname) {
  size_t ilen = strlen(ifname);
  size_t n    = 0;
  for (const char *p = src; (p = strstr(p, TOKEN)) != NULL; p += TOKEN_LEN) n++;

  // subtract first: ifname may be shorter than TOKEN
  size_t len = strlen(src) - (n * TOKEN_LEN) + (n * ilen);
  char  *out = malloc(len + 1);
  if (!out) {
    log_error("dhcp: out of memory rendering `%s'", src);
    return NULL;
  }

  char       *w = out;
  const char *r = src;
  for (const char *p; (p = strstr(r, TOKEN)) != NULL; r = p + TOKEN_LEN) {
    memcpy(w, r, (size_t)(p - r));
    w += p - r;
    memcpy(w, ifname, ilen);
    w += ilen;
  }
  strcpy(w, r);
  return out;
}

// ---------------------------------------------------------------------------
// PATH resolution

static char *find_in_path(const char *bin) {
  if (strchr(bin, '/')) return access(bin, X_OK) == 0 ? strdup(bin) : NULL;

  const char *path = getenv("PATH");
  if (!path || !*path) path = "/sbin:/usr/sbin:/bin:/usr/bin";

  char *dup = strdup(path);
  if (!dup) return NULL;

  char *found = NULL;
  for (char *dir = strtok(dup, ":"); dir; dir = strtok(NULL, ":")) {
    char cand[512];
    if ((size_t)snprintf(cand, sizeof(cand), "%s/%s", dir, bin) >= sizeof(cand)) continue;
    if (access(cand, X_OK) == 0) {
      found = strdup(cand);
      break;
    }
  }
  free(dup);
  return found;
}

// ---------------------------------------------------------------------------

// SIGCHLD -> sem wake; SA_RESTART keeps waitpid intact
static struct sched_sem chld_sem;

struct sched_sem *dhcp_sem(void) {
  return &chld_sem;
}

static void sigchld_handler(int sig) {
  (void)sig;
  sched_sem_signal(&chld_sem, 1);
}

static void arm_sigchld(void) {
  static int armed = 0;
  if (armed) return;
  armed = 1;

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = sigchld_handler;
  sa.sa_flags   = SA_RESTART;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGCHLD, &sa, NULL) != 0) {
    log_warn("dhcp: sigaction SIGCHLD: %s", strerror(errno));
  }
}

// ---------------------------------------------------------------------------
// process table

static struct dhcp_proc *proc_find(const char *ifname) {
  for (struct dhcp_proc *p = procs; p; p = p->next) {
    if (!strcmp(p->ifname, ifname)) return p;
  }
  return NULL;
}

static void proc_drop(struct dhcp_proc *victim) {
  struct dhcp_proc **pp = &procs;
  while (*pp) {
    if (*pp == victim) {
      *pp = victim->next;
      free(victim->ifname);
      free(victim);
      return;
    }
    pp = &(*pp)->next;
  }
}

// ---------------------------------------------------------------------------
// restart schedule

static void restart_drop(struct dhcp_restart *victim) {
  struct dhcp_restart **pp = &restarts;
  while (*pp) {
    if (*pp == victim) {
      *pp = victim->next;
      free(victim->ifname);
      free(victim);
      return;
    }
    pp = &(*pp)->next;
  }
}

static void restart_cancel(const char *ifname) {
  struct dhcp_restart  *r  = restarts;
  struct dhcp_restart **pp = &restarts;
  while (r) {
    struct dhcp_restart *next = r->next;
    if (!ifname || !strcmp(r->ifname, ifname)) {
      if (r->task) sched_remove(r->task);
      *pp = next;
      free(r->ifname);
      free(r);
    } else {
      pp = &r->next;
    }
    r = next;
  }
}

static int  spawn(const char *ifname, int tries);
static void task_restart(void *ud) {
  struct dhcp_restart *r = ud;
  if (sched_delay(r->delay_ms) == 0) spawn(r->ifname, r->tries);
  restart_drop(r);
}

static void restart_arm(const char *ifname, int attempt) {
  struct dhcp_restart *r = calloc(1, sizeof(*r));
  struct sched_opts    opts;

  if (!r) return;
  r->ifname = strdup(ifname);
  if (!r->ifname) {
    free(r);
    return;
  }
  r->tries        = attempt;
  r->delay_ms     = RESTART_BASE_MS << (attempt - 1);
  r->next         = restarts;
  restarts        = r;
  opts.stack_size = STACK_RESTART;
  opts.udata      = r;
  r->task         = sched_create(task_restart, &opts);
  if (!r->task) {
    log_error("dhcp: %s: restart task spawn failed", ifname);
    restart_drop(r);
  }
}

// ---------------------------------------------------------------------------

static int spawn(const char *ifname, int tries) {
  if (proc_find(ifname)) return 0;

  const struct linkd_daemon_cfg *cfg  = daemon_cfg();
  size_t                         argc = cfg->dhcp_client_n;
  if (!argc) {
    log_error("dhcp: %s: no dhcp_client configured", ifname);
    return -1;
  }
  const char *const *tpl = (const char *const *)cfg->dhcp_client;
  arm_sigchld();

  char **argv = calloc(argc + 1, sizeof(char *));
  if (!argv) {
    log_error("dhcp: %s: out of memory", ifname);
    return -1;
  }
  for (size_t i = 0; i < argc; i++) {
    argv[i] = render(tpl[i], ifname);
    if (!argv[i]) {
      for (size_t j = 0; j < i; j++) free(argv[j]);
      free(argv);
      return -1;
    }
  }

  char *exe = find_in_path(argv[0]);
  if (!exe) {
    log_error("dhcp: %s: `%s' not found or not executable", ifname, argv[0]);
    for (size_t i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    return -1;
  }

  pid_t pid = fork();
  if (pid < 0) {
    log_error("dhcp: %s: fork: %s", ifname, strerror(errno));
    free(exe);
    for (size_t i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    return -1;
  }

  if (pid == 0) {
    signal(SIGPIPE, SIG_DFL);
    execv(exe, argv);
    _exit(127);
  }

  struct dhcp_proc *p = calloc(1, sizeof(*p));
  if (!p) {
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    log_error("dhcp: %s: out of memory", ifname);
    free(exe);
    for (size_t i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    return -1;
  }
  p->ifname  = strdup(ifname);
  p->pid     = pid;
  p->tries   = tries;
  p->born_ms = sched_now_ms();
  p->next    = procs;
  procs      = p;

  log_info("dhcp: %s: started %s (pid %d)%s", ifname, exe, (int)pid, tries ? " (restart)" : "");

  free(exe);
  for (size_t i = 0; i < argc; i++) free(argv[i]);
  free(argv);
  return 0;
}

int dhcp_start(const char *ifname) {
  restart_cancel(ifname);
  return spawn(ifname, 0);
}

void dhcp_stop(const char *ifname) {
  struct dhcp_proc *p;

  restart_cancel(ifname);
  p = proc_find(ifname);
  if (!p) return;
  log_info("dhcp: %s: stopping pid %d", ifname, (int)p->pid);
  kill(p->pid, SIGTERM);
  waitpid(p->pid, NULL, 0);
  proc_drop(p);
}

void dhcp_stop_all(void) {
  restart_cancel(NULL);
  while (procs) {
    struct dhcp_proc *p = procs;
    kill(p->pid, SIGTERM);
    waitpid(p->pid, NULL, 0);
    proc_drop(p);
  }
}

// silent until lease expiry, so report dead clients loudly and restart within
// bounds
void dhcp_reap(void) {
  struct dhcp_proc *p = procs;
  while (p) {
    struct dhcp_proc *next = p->next;
    int               status;
    if (waitpid(p->pid, &status, WNOHANG) == p->pid) {
      int     st      = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
      int64_t up      = sched_now_ms() - p->born_ms;
      int     attempt = (up >= HEALTHY_MS) ? 1 : p->tries + 1;
      if (attempt > RESTART_MAX) {
        log_error(
          "dhcp: %s: client pid %d exited (status %d), restarts exhausted, lease will not be renewed",
          p->ifname,
          (int)p->pid,
          st
        );
      } else {
        log_warn(
          "dhcp: %s: client pid %d exited (status %d), restart %d in %llus",
          p->ifname,
          (int)p->pid,
          st,
          attempt,
          (unsigned long long)(RESTART_BASE_MS << (attempt - 1)) / 1000ULL
        );
        restart_arm(p->ifname, attempt);
      }
      proc_drop(p);
    }
    p = next;
  }
}
