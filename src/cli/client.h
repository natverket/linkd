#ifndef __LINKD_CLI_CLIENT_H__
#define __LINKD_CLI_CLIENT_H__

// Send one JSON-RPC request to the control socket, print the matching
// response line. `params_json` may be NULL.
// Returns a process exit code: 0 on result, 1 on error response or failure.
int linkd_call(const char *method, const char *params_json);

#endif // __LINKD_CLI_CLIENT_H__
