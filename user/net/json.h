/* SPDX-License-Identifier: MIT */
#ifndef MAZU_JSON_H
#define MAZU_JSON_H

#include <mazu/base.h>
#include <mazu/byte.h>
#include <mazu/stringdef.h>

/* Append val to buf as a quoted JSON string, escaping as RFC 8259 requires. */
void json_emit_string(struct byte_buf *buf, struct str val);

#endif /* MAZU_JSON_H */
