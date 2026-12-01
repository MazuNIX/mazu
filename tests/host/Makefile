# Host-native unit tests for the Mazu network stack and string parsers.
#
# Compiles and runs on the build host -- no QEMU, no cross-compiler.
# Shadow headers in tests/host/mazu/ override arch-specific RISC-V headers
# while real kernel headers from include/mazu/ provide type definitions.
#
# Usage: make            (builds and runs tests)
#        make clean       (removes build artifacts)

CC       := cc
CFLAGS   := -std=gnu99 -Wall -Wextra -Werror -Wno-keyword-macro -fno-builtin \
            -I. -I../../include -I../../user/net \
            -D__DEBUG__=0 -D__BASENAME__=\"test\"
SRCS     := test_main.c test_tcp_seq.c test_tcp_hash.c test_str_parse.c
# The tests compile shipped headers, so a header change must rebuild them.
HDRS     := $(wildcard mazu/*.h ../../include/mazu/*.h \
              ../../include/mazu/*/*.h ../../user/net/percent.h)
TARGET   := test_host

.PHONY: all clean

all: $(TARGET)
	@echo "=== Host-native tests ==="
	@./$(TARGET)

$(TARGET): $(SRCS) $(HDRS) Makefile
	@echo "  CC      $@"
	@$(CC) $(CFLAGS) -o $@ $(SRCS)

clean:
	@rm -f $(TARGET)
