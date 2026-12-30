/* qmpc - QMP one-shot client for the integration harness.
 * usage: qmpc <socket> < cmd-lines
 * Each stdin line is one QMP command object. The reply is printed.
 * Exit 0 on the last "return", 1 on any "error" reply or transport failure.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define LINE_MAX_LEN 4096

static int   io_fd;
static FILE *mon;

static int send_line(const char *line) {
  if (fprintf(stderr, "> %s\n", line) < 0) {
  }
  if (dprintf(io_fd, "%s\n", line) < 0) return -1;
  return 0;
}

/* one JSON reply, skipping async event lines; persistent buffered stream */
static int qmp_read_until_reply(char *buf, size_t len) {
  while (fgets(buf, (int)len, mon)) {
    size_t n = strlen(buf);
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    if (!n) continue;
    if (strstr(buf, "\"event\":")) continue;
    return 0;
  }
  return -1;
}

static int qmp_expect(const char *what) {
  char buf[LINE_MAX_LEN];

  if (qmp_read_until_reply(buf, sizeof(buf)) != 0) {
    fprintf(stderr, "qmpc: no reply while waiting for %s\n", what);
    return -1;
  }
  printf("%s\n", buf);
  fflush(stdout);
  if (strstr(buf, "\"error\"")) return 1; /* error object, handled by caller */
  return 0;
}

int main(int argc, const char *argv[]) {
  struct sockaddr_un addr;
  char               line[LINE_MAX_LEN];
  int                r;
  int                rc = 0;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <qmp-socket>\n", argv[0]);
    return 2;
  }

  io_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (io_fd < 0) {
    perror("socket");
    return 2;
  }
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  if (strlen(argv[1]) >= sizeof(addr.sun_path)) {
    fprintf(stderr, "qmpc: socket path too long\n");
    return 2;
  }
  strncpy(addr.sun_path, argv[1], sizeof(addr.sun_path) - 1);
  if (connect(io_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    fprintf(stderr, "qmpc: connect %s: %s\n", argv[1], strerror(errno));
    return 2;
  }
  mon = fdopen(io_fd, "r");
  if (!mon) {
    perror("fdopen");
    return 2;
  }

  /* greeting, then capabilities handshake */
  if (qmp_expect("greeting") < 0) return 2;
  if (send_line("{\"execute\":\"qmp_capabilities\"}") != 0) return 2;
  if (qmp_expect("capabilities") < 0) return 2;

  while (fgets(line, sizeof(line), stdin)) {
    size_t n = strlen(line);
    while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
    if (!n) continue;
    if (send_line(line) != 0) {
      rc = 2;
      break;
    }
    r = qmp_expect(line);
    if (r < 0) {
      rc = 2;
      break;
    }
    if (r > 0) {
      rc = 1;
      break;
    }
  }

  close(io_fd);
  return rc;
}
