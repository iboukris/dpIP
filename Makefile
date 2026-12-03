PROG = dpip_app
LIB  = libdpip.a

CC      = gcc
PKGCONF = pkg-config
TOP     := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

# BUILD=debug (default): -O0 with ASan/UBSan, and costly invariant checks
# (DPIP_DEBUG_INVARIANTS).  BUILD=release: -O2, neither; fortify and stack
# canaries instead.  Switching rebuilds every object (see BUILD_STAMP).
BUILD ?= debug
ifeq ($(BUILD),release)
OPTFLAGS = -O2 -g -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong
else
OPTFLAGS = -O0 -g3 -fsanitize=address,undefined -fno-sanitize-recover=all \
           -DDPIP_DEBUG_INVARIANTS
endif

CFLAGS  = $(OPTFLAGS) -Werror -Wall -Wextra -MMD -MP
CFLAGS += -I$(TOP)src/include
CFLAGS += $(shell $(PKGCONF) --cflags libdpdk)
LDFLAGS = -lpthread -lm -ldl
LDFLAGS += $(shell $(PKGCONF) --libs libdpdk)

include src/Makefile

# example app
EXAMPLE_SRCS = example/main.c example/http_server.c \
               example/tcp_echo_server.c example/tcp_proxy_server.c \
               example/udp_proxy_server.c \
               example/raw_echo_server.c
EXAMPLE_OBJS = $(EXAMPLE_SRCS:.c=.o)

# unit test binary
UNIT_SRCS = $(wildcard src/unit/*.c)
UNIT_OBJS = $(UNIT_SRCS:.c=.o)
UNIT_BIN  = src/unit/unit_tests

ALL_OBJS = $(EXAMPLE_OBJS) $(DPIP_CORE_OBJS) $(UNIT_OBJS)
BUILD_STAMP = .build-$(BUILD)
CLEANFILES = $(PROG) $(LIB) $(ALL_OBJS) $(ALL_OBJS:.o=.d) $(UNIT_BIN) tags .build-debug .build-release

.PHONY: all
all: $(LIB) $(PROG) $(UNIT_BIN)

# objects of the other build mode must not be linked in (after 'all', so
# that the default goal stays 'all')
$(BUILD_STAMP):
	rm -f .build-debug .build-release $(ALL_OBJS)
	touch $@
$(ALL_OBJS): $(BUILD_STAMP)

# rm first: ar would keep the member of a source dropped from the list
$(LIB): $(DPIP_CORE_OBJS)
	rm -f $@
	$(AR) rcs $@ $^

$(PROG): $(EXAMPLE_OBJS) $(LIB)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(UNIT_BIN): $(UNIT_OBJS) $(LIB)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

# The whole suite runs with the default congestion control (cubic); the
# stress tests (dpip sending and receiving under netem) run again under
# each of these, and once with SACK off on the kernel side (NewReno) and
# the checksums computed by the stack instead of the TAP PMD.
STRESS_CCS = reno bbr
STRESS = -m "netem or cc"

.PHONY: test
test: all
	@if [ -d $(TOP)/tests/temp3 ]; then rm -rf $(TOP)/tests/temp3; fi; \
	if [ -d $(TOP)/tests/temp2 ]; then mv $(TOP)/tests/temp2 $(TOP)/tests/temp3; fi; \
	if [ -d $(TOP)/tests/temp1 ]; then mv $(TOP)/tests/temp1 $(TOP)/tests/temp2; fi; \
	if [ -d $(TOP)/tests/temp ]; then mv $(TOP)/tests/temp $(TOP)/tests/temp1; fi; \
	mkdir -p $(TOP)/tests/temp
	$(UNIT_BIN) --no-pci --no-huge --no-shconf -l 0,1 --log-level=dpip:debug \
		2> $(TOP)/tests/temp/unit-tests.log
	@BUILD=$(BUILD) bash $(TOP)/tests/run.sh
	@for cc in $(STRESS_CCS); do \
		echo "== stress tests, congestion control $$cc =="; \
		BUILD=$(BUILD) DPIP_TCP_CC=$$cc TESTDIR=$(TOP)/tests/temp/$$cc \
			bash $(TOP)/tests/run.sh $(STRESS) || exit 1; \
	done
	@echo "== stress tests, no SACK, checksums in software =="
	@BUILD=$(BUILD) DPIP_TEST_SACK=0 DPIP_CKSUM_OFFLOAD=0 TESTDIR=$(TOP)/tests/temp/nosack \
		bash $(TOP)/tests/run.sh $(STRESS)

# make install BUILD=release [PREFIX=/usr/local] [DESTDIR=]: the library,
# its headers and a pkg-config file.  Not the default build's library:
# that one needs the sanitizer runtime at link time.
PREFIX ?= /usr/local
VERSION = 0.1.0

.PHONY: install
install: $(LIB)
	@[ "$(BUILD)" = release ] || { echo "install: run it with BUILD=release"; exit 1; }
	install -d $(DESTDIR)$(PREFIX)/lib/pkgconfig $(DESTDIR)$(PREFIX)/include
	install -m 644 $(LIB) $(DESTDIR)$(PREFIX)/lib/
	cp -r src/include/dpip $(DESTDIR)$(PREFIX)/include/
	@printf '%s\n' 'prefix=$(PREFIX)' 'libdir=$${prefix}/lib' \
		'includedir=$${prefix}/include' '' 'Name: libdpip' \
		'Description: TCP/IP stack for DPDK' 'Version: $(VERSION)' \
		'Requires: libdpdk' 'Libs: -L$${libdir} -ldpip -lm' \
		'Cflags: -I$${includedir}' \
		> $(DESTDIR)$(PREFIX)/lib/pkgconfig/libdpip.pc

.PHONY: tags
tags:
	ctags -R --exclude .git --exclude tests/temp .

clean:
	-@rm -rf $(CLEANFILES)

-include $(ALL_OBJS:.o=.d)
