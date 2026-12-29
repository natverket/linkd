#define _GNU_SOURCE

#include "kgabis/parson.h"

#include "registry.h"

#define DISCOVER_INSTRUCTIONS "linkd control socket: newline-delimited JSON-RPC 2.0; peer must hold CAP_NET_ADMIN."

static JSON_Value *method_entry(const struct ctl_method *m) {
  JSON_Value  *schema = json_parse_string(m->input_schema);
  JSON_Value  *e      = json_value_init_object();
  JSON_Object *eo     = json_value_get_object(e);

  json_object_set_string(eo, "name", m->name);
  if (m->title) json_object_set_string(eo, "title", m->title);
  json_object_set_string(eo, "description", m->description);
  json_object_set_value(eo, "inputSchema", schema);
  return e;
}

static JSON_Value *h_server_discover(const JSON_Value *params, int *err_code, const char **err_msg) {
  JSON_Value  *v        = json_value_init_object();
  JSON_Object *o        = json_value_get_object(v);
  JSON_Value  *versions = json_value_init_array();
  JSON_Value  *caps     = json_value_init_object();
  JSON_Value  *methods  = json_value_init_array();
  JSON_Value  *meta     = json_value_init_object();
  JSON_Value  *info     = json_value_init_object();

  (void)params;
  (void)err_code;
  (void)err_msg;

  json_object_set_string(o, "resultType", "complete");
  json_array_append_string(json_value_get_array(versions), "1");
  json_object_set_value(o, "supportedVersions", versions);
  json_object_set_value(json_value_get_object(caps), "methods", json_value_init_object());
  json_object_set_value(o, "capabilities", caps);

  for (int i = 0; i < ctl_method_count(); i++)
    json_array_append_value(json_value_get_array(methods), method_entry(ctl_method_at(i)));
  json_object_set_value(o, "methods", methods);

  json_object_set_string(json_value_get_object(info), "name", "linkd");
  json_object_set_string(json_value_get_object(info), "version", "1");
  json_object_set_value(json_value_get_object(meta), "io.modelcontextprotocol/serverInfo", info);
  json_object_set_value(o, "_meta", meta);

  json_object_set_string(o, "instructions", DISCOVER_INSTRUCTIONS);
  json_object_set_number(o, "ttlMs", 3600000);
  json_object_set_string(o, "cacheScope", "private");
  return v;
}

static const struct ctl_method method_server_discover = {
  "server/discover",
  NULL,
  "List versions, capabilities and methods.",
  "{\"type\":\"object\",\"properties\":{\"_meta\":{\"type\":\"object\"}},"
  "\"additionalProperties\":false}",
  h_server_discover,
};

__attribute__((constructor)) static void register_server_discover(void) {
  ctl_register(&method_server_discover);
}
