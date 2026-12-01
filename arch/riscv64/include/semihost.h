/* SPDX-License-Identifier: MIT */

#ifndef MAZU_SEMIHOST_H
#define MAZU_SEMIHOST_H

#if CONFIG_SEMIHOSTING

#include <mazu/base.h>
#include <mazu/stringdef.h>

/* Console output. */
void semihost_write_str(struct str s);

/* System operations. */
__noreturn void semihost_exit(i32 code);
i32 semihost_get_cmdline(char *buf, sz len, sz *actual_len);

#endif /* CONFIG_SEMIHOSTING */
#endif /* MAZU_SEMIHOST_H */
