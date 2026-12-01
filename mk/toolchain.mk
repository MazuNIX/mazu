# mk/toolchain.mk - Cross-compiler detection and flags for Mazu

ifndef _MK_TOOLCHAIN_INCLUDED
_MK_TOOLCHAIN_INCLUDED := 1

CROSS_COMPILE ?= riscv-none-elf-
CC  := $(CROSS_COMPILE)gcc
AS  := $(CROSS_COMPILE)gcc
LD  := $(CROSS_COMPILE)ld
OBJCOPY := $(CROSS_COMPILE)objcopy

# Architecture flags
ARCH_CFLAGS := -march=rv64imac_zicsr -mabi=lp64 -mcmodel=medany -mno-relax

# Compiler flags
CFLAGS_BASE := -std=gnu99 -ffreestanding -fno-builtin -nostdinc \
               -Wall -Wextra -Wuninitialized -pedantic

# Preprocessor flags
CPPFLAGS := -MMD -MP -Iinclude/ -Iarch/$(ARCH)/include -I.

# Performance flags (controlled by RELEASE env var)
ifneq ($(RELEASE),)
PERF_FLAGS := -O2
else
PERF_FLAGS := -ggdb
endif

# One section per function and object, so the linker can drop whatever nothing
# references (--gc-sections below).
CFLAGS := $(PERF_FLAGS) $(ARCH_CFLAGS) $(CFLAGS_BASE) \
          -ffunction-sections -fdata-sections

# Stack-protector (CONFIG_STACK_PROTECTOR=y)
ifneq ($(filter y,$(CONFIG_STACK_PROTECTOR)),)
CFLAGS += -fstack-protector-strong
endif

# UBSan trap mode (CONFIG_UBSAN=y) — no runtime needed; ebreak on UB
ifneq ($(filter y,$(CONFIG_UBSAN)),)
CFLAGS += -fsanitize=undefined -fno-sanitize-recover=all -fsanitize-trap=all
endif

# Linker
LIBGCC = $(shell $(CC) $(ARCH_CFLAGS) --print-libgcc-file-name)
# The kernel links at the configured base address, and kernel.ld checks that the
# image ends below the dynamic region. Kconfig accepts a hex value typed without
# 0x, and config.h gets the prefix added, but .config keeps the value as typed
# and ld would read it as decimal.
kconfig_hex = 0x$(patsubst 0x%,%,$(patsubst 0X%,%,$(1)))
LDSCRIPT := arch/$(ARCH)/kernel.ld
ARCH_LDFLAGS := -m elf64lriscv --no-relax -T $(LDSCRIPT) \
                --defsym=KERN_BASE_PADDR=$(call kconfig_hex,$(CONFIG_KERN_BASE_PADDR)) \
                --defsym=KERN_DYN_PADDR=$(call kconfig_hex,$(CONFIG_KERN_DYN_PADDR)) \
                --gc-sections

endif # _MK_TOOLCHAIN_INCLUDED
