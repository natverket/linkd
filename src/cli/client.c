#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include "kgabis/parson.h"

#include "cli/client.h"
#include "ctl.h"

#define CLIENT_ID        1
#define CLIENT_TIMEOUT_S 10
#define CLIENT_READ_MAX  (64 * 1024)

static int connect_daemon(void) {
  struct sockaddr_un addr;
  struct timeval     tv = {.tv_sec = CLIENT_TIMEOUT_S, .tv_usec = 0};
  int                fd;

  fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    perror("socket");
    return -1;
  }

  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, CTL_SOCKET_PATH, sizeof(addr.sun_path) - 1);

  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    fprintf(stderr, "connect %s failed: %s\nIs linkd running?\n", CTL_SOCKET_PATH, strerror(errno));
    close(fd);
    return -1;
  }
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  return fd;
}

// {"jsonrpc":"2.0","id":1,"method":m,"params":p}; params parsed from raw JSON.
static char *build_request(const char *method, const char *params_json) {
  JSON_Value  *v    = json_value_init_object();
  JSON_Object *o    = json_value_get_object(v);
  char        *line = NULL;
  char        *serialized;

  json_object_set_string(o, "jsonrpc", "2.0");
  json_object_set_number(o, "id", CLIENT_ID);
  json_object_set_string(o, "method", method);
  if (params_json && *params_json) {
    JSON_Value *params = json_parse_string(params_json);
    if (!params) {
      fprintf(stderr, "linkctl: invalid params JSON\n");
      json_value_free(v);
      return NULL;
    }
    json_object_set_value(o, "params", params);
  }

  serialized = json_serialize_to_string(v);
  json_value_free(v);
  if (!serialized) return NULL;

  line = malloc(strlen(serialized) + 2);
  if (line) {
    strcpy(line, serialized);
    strcat(line, "\n");
  }
  json_free_serialized_string(serialized);
  return line;
}

static int write_all(int fd, const char *buf) {
  size_t len = strlen(buf), off = 0;

  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      fprintf(stderr, "write failed: %s\n", strerror(errno));
      return -1;
    }
    off += (size_t)n;
  }
  return 0;
}

// Read lines until EOF; return the first whose id matches CLIENT_ID.
// Sets *is_error. Caller frees.
static char *read_matching(int fd, int *is_error) {
  char  line[CLIENT_READ_MAX];
  FILE *in    = fdopen(fd, "r");
  char *found = NULL;

  *is_error = 0;
  if (!in) return NULL;

  while (fgets(line, sizeof(line), in)) {
    JSON_Value  *v = json_parse_string(line);
    JSON_Object *o = v ? json_value_get_object(v) : NULL;
    if (!o) {
      json_value_free(v);
      continue;
    }
    if (json_object_get_number(o, "id") != CLIENT_ID) {
      json_value_free(v);
      continue;
    }
    *is_error = json_object_has_value(o, "error") == 1;
    found     = strdup(line);
    json_value_free(v);
    break;
  }
  fclose(in);
  return found;
}

// true when the control socket accepts connections: distinguishes "no
// daemon" from "daemon refused the request" for the ifup/ifdown fallback
int linkd_reachable(void) {
  struct sockaddr_un addr;
  int                fd, ok;

  fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, CTL_SOCKET_PATH, sizeof(addr.sun_path) - 1);
  ok = (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
  close(fd);
  return ok;
}

int linkd_call(const char *method, const char *params_json) {
  char *request, *response;
  int   is_error = 0, fd;

  request = build_request(method, params_json);
  if (!request) return 1;

  fd = connect_daemon();
  if (fd < 0) {
    free(request);
    return 1;
  }

  if (write_all(fd, request) != 0) {
    close(fd);
    free(request);
    return 1;
  }
  free(request);
  shutdown(fd, SHUT_WR); // half-close: prompt the server to finish replies

  response = read_matching(fd, &is_error);
  close(fd);

  if (!response) {
    fprintf(stderr, "no response from linkd\n");
    return 1;
  }
  fputs(response, stdout);
  free(response);
  return is_error ? 1 : 0;
}
