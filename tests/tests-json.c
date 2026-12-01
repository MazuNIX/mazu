/* SPDX-License-Identifier: MIT */
/* Self-tests for JSON string output. */

#include <mazu/selftest.h>
#include <mazu/string.h>

#include "tests-common.h"

/* Quotes, backslashes, and control characters are escaped, and the rest passes
 * through unchanged.
 */
static i32 selftest_json_emit_string(void)
{
    byte mem[128];
    struct byte_buf buf = byte_buf_new(mem, 0, sizeof(mem));

    json_emit_string(&buf, STR("a\"b\\c\n\r\t\x01 z"));
    struct str out = str_new((char *) buf.dat, buf.len);
    SELFTEST_ASSERT(str_is_equal(out, STR("\"a\\\"b\\\\c\\n\\r\\t\\u0001 z\"")),
                    1);
    return 0;
}
DEFINE_SELFTEST(json_emit_string, selftest_json_emit_string);
