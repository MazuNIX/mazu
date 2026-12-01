/* SPDX-License-Identifier: MIT */
/*
 * Percent decoding (RFC 3986 section 2.1), shared by the web server and its
 * host tests.
 */
#ifndef MAZU_PERCENT_H
#define MAZU_PERCENT_H

#include <mazu/string.h>

/* Decode src into dst, which holds cap bytes, and return the decoded length.
 * Returns none on an incomplete or non-hexadecimal escape, on an encoded NUL,
 * on output longer than cap, and, unless allow_separators, on an encoded '/' or
 * '\\', which would smuggle a path separator past segment checks.
 */
static inline struct option_sz percent_decode(struct str src,
                                              char *dst,
                                              sz cap,
                                              bool allow_separators)
{
    sz d = 0;
    for (sz i = 0; i < src.len;) {
        if (d >= cap)
            return option_sz_none();
        if (src.dat[i] != '%') {
            dst[d++] = src.dat[i++];
            continue;
        }
        if (i + 2 >= src.len)
            return option_sz_none();
        i32 hi = ascii_hex_value(src.dat[i + 1]);
        i32 lo = ascii_hex_value(src.dat[i + 2]);
        if (hi < 0 || lo < 0)
            return option_sz_none();
        u32 ch = (u32) (hi << 4) | (u32) lo;
        if (ch == 0 || (!allow_separators && (ch == '/' || ch == '\\')))
            return option_sz_none();
        dst[d++] = (char) ch;
        i += 3;
    }
    return option_sz_ok(d);
}

#endif /* MAZU_PERCENT_H */
