#define _GNU_SOURCE

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "kgabis/parson.h"
#include "rxi/log.h"

#include "ctl.h"
#include "ctl/registry.h"

#define CTL_TIMEOUT_S 5
#define CTL_LINE_MAX  (64 * 1024)
#define CTL_BACKLOG   8
#define CAP_NET_ADMIN_BIT 12

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 91  /* linux/socket.h, kernel >= 5.14 */
#endif

static int   listener_fd = -1;
static char *config_path;

const char *ctl_config_path(void) {
  return config_path;
}

// ---------------------------------------------------------------------------
// peer gate: CAP_NET_ADMIN via pidfd -> pid -> CapEff. uid 0 always passes.

static int pidfd_to_pid(int pidfd, pid_t *pid_out) {
  char path[64], line[256];
  FILE *f;

  snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", pidfd);
  f = fopen(path, "r");
  if (!f) return -1;
  while (fgets(line, sizeof(line), f)) {
    if (!strncmp(line, "Pid:", 4)) {
      long v;
      fclose(f);
      if (sscanf(line + 4, "%ld", &v) != 1 || v <= 0) return -1;
      *pid_out = (pid_t)v;
      return 0;
    }
  }
  fclose(f);
  return -1;
}

static int pid_has_cap_net_admin(pid_t pid) {
  char path[64], line[256];
  FILE *f;

  snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
  f = fopen(path, "r");
  if (!f) return -1;
  while (fgets(line, sizeof(line), f)) {
    if (!strncmp(line, "CapEff:", 7)) {
      uint64_t caps;
      fclose(f);
      if (sscanf(line + 7, "%" SCNx64, &caps) != 1) return -1;
      return (caps >> CAP_NET_ADMIN_BIT) & 1;
    }
  }
  fclose(f);
  return -1;
}

// Fail closed on any unreadable or unexpected shape.
static int peer_allowed(int fd) {
  struct ucred cred;
  socklen_t len = sizeof(cred);
  int pidfd = -1;
  socklen_t pidfd_len = sizeof(pidfd);
  pid_t pid = -1;

  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0 && cred.uid == 0)
    return 1;

  if (getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &pidfd, &pidfd_len) != 0) {
    log_warn("ctl: SO_PEERPIDFD: %s", strerror(errno));
    return 0;
  }
  if (pidfd_to_pid(pidfd, &pid) != 0) {
    log_warn("ctl: peer pidfd unreadable: %s", strerror(errno));
    close(pidfd);
    return 0;
  }
  close(pidfd);

  if (pid_has_cap_net_admin(pid) != 1) {
    log_warn("ctl: rejecting peer pid %d (no CAP_NET_ADMIN)", (int)pid);
    return 0;
  }
  return 1;
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 framing

static void echo_id(JSON_Object *resp, const JSON_Value *id) {
  switch (json_value_get_type(id)) {
  case JSONNumber:
    json_object_set_number(resp, "id", json_value_get_number(id));
    break;
  case JSONString:
    json_object_set_string(resp, "id", json_value_get_string(id));
    break;
  default:
    json_object_set_null(resp, "id");
    break;
  }
}

// code 0 -> result (NULL result = default {"resultType":"complete"});
// otherwise an error object. result ownership passes in.
static JSON_Value *make_response(const JSON_Value *id, JSON_Value *result,
                                 int code, const char *msg) {
  JSON_Value *v = json_value_init_object();
  JSON_Object *o = json_value_get_object(v);

  json_object_set_string(o, "jsonrpc", "2.0");
  if (id) echo_id(o, id);
  else json_object_set_null(o, "id");

  if (code == 0) {
    if (!result) {
      result = json_value_init_object();
      json_object_set_string(json_value_get_object(result), "resultType", "complete");
    }
    json_object_set_value(o, "result", result);
  } else {
    JSON_Value *e = json_value_init_object();
    json_object_set_number(json_value_get_object(e), "code", code);
    json_object_set_string(json_value_get_object(e), "message", msg ? msg : "error");
    json_object_set_value(o, "error", e);
    if (result) json_value_free(result);
  }
  return v;
}

static void send_value(int fd, JSON_Value *v) {
  char *s = json_serialize_to_string(v);
  size_t len, off = 0;
  char nl = '\n';

  if (!s) {
    log_error("ctl: serialize failed");
    return;
  }
  len = strlen(s);
  while (off < len + 1) {
    const char *src = off < len ? s + off : &nl;
    size_t want = off < len ? len - off : 1;
    ssize_t n = write(fd, src, want);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      log_warn("ctl: write: %s", strerror(errno));
      break;
    }
    off += (size_t)n;
  }
  json_free_serialized_string(s);
}

// JSON Schema subset per descriptor: type "object", properties (with type),
// required. Undeclared keys are rejected; "_meta" is always allowed (MCP
// forward compatibility).
static const char *value_type_name(JSON_Value_Type t) {
  switch (t) {
  case JSONNull: return "null";
  case JSONBoolean: return "boolean";
  case JSONNumber: return "number";
  case JSONString: return "string";
  case JSONObject: return "object";
  case JSONArray: return "array";
  default: return "invalid";
  }
}

static int type_ok(const JSON_Value *prop, const JSON_Value *val) {
  const char *want = prop ? json_object_get_string(json_value_get_object(prop), "type") : NULL;
  return !want || strcmp(want, value_type_name(json_value_get_type(val))) == 0;
}

static int validate_params(const JSON_Object *schema, const JSON_Object *params,
                           char *msg, size_t msgsz) {
  const JSON_Object *props;
  const JSON_Array *req;
  size_t i, n;

  if (!schema) {
    snprintf(msg, msgsz, "malformed input schema");
    return -1;
  }
  props = json_object_get_object(schema, "properties");

  n = params ? json_object_get_count(params) : 0;
  for (i = 0; i < n; i++) {
    const char *key = json_object_get_name(params, i);
    const JSON_Value *val = json_object_get_value_at(params, i);
    const JSON_Value *prop = props ? json_object_get_value(props, key) : NULL;

    if (!key) {
      snprintf(msg, msgsz, "malformed params");
      return -1;
    }
    if (!prop) {
      if (!strcmp(key, "_meta")) continue;
      snprintf(msg, msgsz, "unknown parameter '%s'", key);
      return -1;
    }
    if (!type_ok(prop, val)) {
      snprintf(msg, msgsz, "parameter '%s' has wrong type", key);
      return -1;
    }
  }

  req = json_object_get_array(schema, "required");
  for (i = 0; req && i < json_array_get_count(req); i++) {
    const char *name = json_array_get_string(req, i);
    if (!name) continue;
    if (!params || !json_object_get_value(params, name)) {
      snprintf(msg, msgsz, "parameter '%s' is required", name);
      return -1;
    }
  }
  return 0;
}

// Dispatch one request. *reply stays NULL for notifications (no id).
static void handle_request(JSON_Value *req, JSON_Value **reply) {
  JSON_Object *o = json_value_get_object(req);
  const JSON_Value *id = o ? json_object_get_value(o, "id") : NULL;
  const JSON_Value *params = o ? json_object_get_value(o, "params") : NULL;
  const struct ctl_method *m;
  const char *method, *ver;
  JSON_Value *result = NULL;
  int code = 0;
  const char *msg = NULL;

  *reply = NULL;

  ver = o ? json_object_get_string(o, "jsonrpc") : NULL;
  method = o ? json_object_get_string(o, "method") : NULL;
  if (!o || !method || !ver || strcmp(ver, "2.0")) {
    *reply = make_response(id, NULL, -32600, "invalid request");
    return;
  }
  if (params && json_value_get_type(params) != JSONObject) {
    *reply = make_response(id, NULL, -32602, "invalid params");
    return;
  }

  m = ctl_lookup(method);
  if (!m) {
    code = -32601;
    msg = "method not found";
  } else {
    JSON_Value *schema = json_parse_string(m->input_schema);
    char vmsg[128];

    if (validate_params(json_value_get_object(schema),
                        params ? json_value_get_object(params) : NULL,
                        vmsg, sizeof(vmsg)) != 0) {
      code = -32602;
      msg = vmsg;
    } else {
      result = m->fn(params, &code, &msg);
    }
    json_value_free(schema);
  }

  if (!id) {
    if (result) json_value_free(result);
    return;
  }
  *reply = make_response(id, result, code, msg);
}

// All-notification batches get no response, per spec.
static void handle_batch(int fd, JSON_Value *arr) {
  JSON_Array *a = json_value_get_array(arr);
  size_t count = json_array_get_count(a);
  JSON_Value *outer = NULL;
  JSON_Array *outs = NULL;

  if (count == 0) {
    JSON_Value *bad = make_response(NULL, NULL, -32600, "invalid request");
    send_value(fd, bad);
    json_value_free(bad);
    return;
  }

  for (size_t i = 0; i < count; i++) {
    JSON_Value *reply = NULL;
    handle_request(json_array_get_value(a, i), &reply);
    if (!reply) continue;
    if (!outer) {
      outer = json_value_init_array();
      outs = json_value_get_array(outer);
    }
    json_array_append_value(outs, reply);
  }
  if (outer) send_value(fd, outer);
  json_value_free(outer);
}

// Read lines until EOF, timeout, or socket error. Owns and closes fd.
static void ctl_serve(int fd) {
  char line[CTL_LINE_MAX];
  FILE *in = fdopen(fd, "r");

  if (!in) {
    close(fd);
    return;
  }

  while (fgets(line, sizeof(line), in)) {
    size_t len = strlen(line);
    JSON_Value *req, *reply = NULL;
    int overflow = 0;

    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
      line[--len] = '\0';
    if (len == sizeof(line) - 1) {
      int c;
      overflow = 1;
      while ((c = fgetc(in)) != EOF && c != '\n') {}
    }
    if (len == 0) continue;

    req = overflow ? NULL : json_parse_string(line);
    if (!req) {
      reply = make_response(NULL, NULL, -32700, "parse error");
      send_value(fd, reply);
      json_value_free(reply);
      continue;
    }
    if (json_value_get_type(req) == JSONArray) {
      handle_batch(fd, req);
    } else {
      handle_request(req, &reply);
      if (reply) {
        send_value(fd, reply);
        json_value_free(reply);
      }
    }
    json_value_free(req);
  }
  fclose(in);
}

static void ctl_accept(void) {
  struct timeval tv = { .tv_sec = CTL_TIMEOUT_S, .tv_usec = 0 };
  int fd;

  // Blocking accepted fd: fgets must not see EAGAIN as EOF. Timeout bounds it.
  fd = accept(listener_fd, NULL, NULL);
  if (fd < 0) return;

  if (!peer_allowed(fd)) {
    close(fd);
    return;
  }
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 ||
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) {
    log_warn("ctl: setsockopt timeout: %s", strerror(errno));
  }
  ctl_serve(fd);
}

int ctl_init(const char *path) {
  struct sockaddr_un addr;

  config_path = path ? strdup(path) : NULL;
  if (path && !config_path) {
    log_error("ctl: out of memory");
    return -1;
  }

  listener_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (listener_fd < 0) {
    log_error("ctl: socket: %s", strerror(errno));
    return -1;
  }

  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, CTL_SOCKET_PATH, sizeof(addr.sun_path) - 1);

  unlink(CTL_SOCKET_PATH); // stale inode from a crash
  if (bind(listener_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    log_error("ctl: bind %s: %s", CTL_SOCKET_PATH, strerror(errno));
    close(listener_fd);
    listener_fd = -1;
    return -1;
  }
  // Access control is the capability gate; file mode must not pre-block it.
  if (chmod(CTL_SOCKET_PATH, 0666) != 0) {
    log_warn("ctl: chmod %s: %s", CTL_SOCKET_PATH, strerror(errno));
  }
  if (listen(listener_fd, CTL_BACKLOG) != 0) {
    log_error("ctl: listen %s: %s", CTL_SOCKET_PATH, strerror(errno));
    close(listener_fd);
    listener_fd = -1;
    unlink(CTL_SOCKET_PATH);
    return -1;
  }

  log_info("ctl: listening on %s", CTL_SOCKET_PATH);
  return 0;
}

void ctl_fini(void) {
  if (listener_fd >= 0) {
    close(listener_fd);
    listener_fd = -1;
  }
  unlink(CTL_SOCKET_PATH);
  free(config_path);
  config_path = NULL;
}

int ctl_pollfds(struct pollfd *pfds, int max) {
  if (listener_fd < 0 || max < 1) return 0;
  pfds[0].fd = listener_fd;
  pfds[0].events = POLLIN;
  pfds[0].revents = 0;
  return 1;
}

void ctl_dispatch(struct pollfd *pfds, int n) {
  for (int i = 0; i < n; i++) {
    if (pfds[i].fd != listener_fd) continue;
    if (pfds[i].revents & POLLIN) ctl_accept();
  }
}
