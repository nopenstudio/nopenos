#ifndef NOPEN_JSON_API1_H
#define NOPEN_JSON_API1_H
#include "nopen_os_api1.h"

typedef struct { size_t bytes, nodes, depth; } npa_json_limits;
/* Zero fields select defaults; the public ceilings still apply. */
npa_status npa_json_parse(npa_span input, npa_json_limits limits, npa_value *out);
npa_status npa_json_write(npa_value x, npa_json_limits limits, npa_buf *out);

#endif
