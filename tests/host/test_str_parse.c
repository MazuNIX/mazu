/* SPDX-License-Identifier: MIT */
/*
 * Host tests for the string parsers behind the web server: str_parse_u64,
 * str_eq_ci and percent_decode, compiled from the shipped headers.
 */

#include <mazu/string.h>

#include "percent.h"

/* Reached only if an option accessor's assertion fails. */
struct result print_str(struct str str)
{
    (void) str;
    return result_ok();
}

/* Parse s, which must succeed with the value want. */
static bool parses_to(struct str s, u64 want)
{
    struct option_u64 v = str_parse_u64(s);
    return !v.is_none && option_u64_checked(v) == want;
}

static bool rejects(struct str s)
{
    return str_parse_u64(s).is_none;
}

/* Test: valid decimal strings. */
int test_parse_u64_valid(void)
{
    return parses_to(STR("12345"), 12345) && parses_to(STR("1"), 1) ? 0 : 1;
}

/* Test: zero parses correctly. */
int test_parse_u64_zero(void)
{
    return parses_to(STR("0"), 0) ? 0 : 1;
}

/* Test: U64_MAX boundary (18446744073709551615). */
int test_parse_u64_max(void)
{
    return parses_to(STR("18446744073709551615"), U64_MAX) ? 0 : 1;
}

/* Test: empty string rejected. */
int test_parse_u64_empty(void)
{
    return rejects(STR("")) ? 0 : 1;
}

/* Test: non-digit characters rejected anywhere. */
int test_parse_u64_non_digit(void)
{
    return rejects(STR("abc")) && rejects(STR("12x4")) &&
                   rejects(STR(" 123")) && rejects(STR("123 "))
               ? 0
               : 1;
}

/* Test: overflow detection (value > U64_MAX). */
int test_parse_u64_overflow(void)
{
    return rejects(STR("18446744073709551616")) &&
                   rejects(STR("99999999999999999999"))
               ? 0
               : 1;
}

/* Test: case-insensitive equality folds ASCII letters only. */
int test_str_eq_ci(void)
{
    if (!str_eq_ci(STR("WebSocket"), STR("websocket")))
        return 1;
    if (str_eq_ci(STR("websocket"), STR("websocke")))
        return 1;
    /* '@' and '`' differ by the same bit as 'A' and 'a'. */
    if (str_eq_ci(STR("@"), STR("`")))
        return 1;
    return 0;
}

/* Decode src into a small buffer and compare with want. */
static bool decodes_to(struct str src, bool separators, struct str want)
{
    char dst[16];
    struct option_sz len = percent_decode(src, dst, sizeof(dst), separators);
    return !len.is_none &&
           str_is_equal(str_new(dst, option_sz_checked(len)), want);
}

static bool refuses(struct str src, bool separators)
{
    char dst[16];
    return percent_decode(src, dst, sizeof(dst), separators).is_none;
}

/* Test: escapes of either case decode, including one that ends the input. */
int test_percent_decode_valid(void)
{
    return decodes_to(STR("/a%20b%4A%4a"), false, STR("/a bJJ")) &&
                   decodes_to(STR("%2Fetc%5c"), true, STR("/etc\\"))
               ? 0
               : 1;
}

/* Test: malformed escapes and an encoded NUL are refused. */
int test_percent_decode_malformed(void)
{
    return refuses(STR("%"), true) && refuses(STR("a%4"), true) &&
                   refuses(STR("%zz"), true) && refuses(STR("%00"), true)
               ? 0
               : 1;
}

/* Test: encoded separators are refused unless allowed. */
int test_percent_decode_separators(void)
{
    return refuses(STR("a%2fb"), false) && refuses(STR("a%5Cb"), false) ? 0 : 1;
}

/* Test: output longer than the buffer is refused. */
int test_percent_decode_capacity(void)
{
    return decodes_to(STR("0123456789abcdef"), false,
                      STR("0123456789abcdef")) &&
                   refuses(STR("0123456789abcdefg"), false)
               ? 0
               : 1;
}
