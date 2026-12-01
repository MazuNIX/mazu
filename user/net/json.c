/* SPDX-License-Identifier: MIT */
/* JSON string output for the web server's REST responses. */

#include "json.h"
#include <mazu/string.h>

static void emit_raw(struct byte_buf *buf, const char *s, sz len)
{
    byte_buf_append(buf, byte_view_new((void *) s, len));
}

static void emit_char(struct byte_buf *buf, char c)
{
    byte_buf_append(buf, byte_view_new(&c, 1));
}

void json_emit_string(struct byte_buf *buf, struct str val)
{
    emit_char(buf, '"');
    for (sz i = 0; i < val.len; i++) {
        char c = val.dat[i];
        switch (c) {
        case '"':
            emit_raw(buf, "\\\"", 2);
            break;
        case '\\':
            emit_raw(buf, "\\\\", 2);
            break;
        case '\n':
            emit_raw(buf, "\\n", 2);
            break;
        case '\r':
            emit_raw(buf, "\\r", 2);
            break;
        case '\t':
            emit_raw(buf, "\\t", 2);
            break;
        default:
            if ((u8) c < 0x20) {
                /* Control character: emit \u00XX. */
                char hex[6] = {'\\', 'u', '0', '0', 0, 0};
                hex[4] = "0123456789abcdef"[(c >> 4) & 0xf];
                hex[5] = "0123456789abcdef"[c & 0xf];
                emit_raw(buf, hex, 6);
            } else {
                emit_char(buf, c);
            }
            break;
        }
    }
    emit_char(buf, '"');
}

#include __INC_TEST(json)
