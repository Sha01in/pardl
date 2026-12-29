# Prefer FTLC when installed. Override with make CC=gcc or CC=clang.
ifeq ($(origin CC),default)
CC := $(shell command -v ftlc >/dev/null 2>&1 && echo ftlc || echo cc)
endif
CFLAGS ?= -O3 -Wall -Wextra -Werror
PREFIX ?= $(HOME)/.local

pardl: src/pardl.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=gnu23 -pthread $(LDFLAGS) -o $@ $< $(LDLIBS)

.PHONY: test install clean
test: pardl
	python3 tests/run_tests.py

install: pardl
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 755 pardl "$(DESTDIR)$(PREFIX)/bin/pardl"

clean:
	$(RM) pardl
