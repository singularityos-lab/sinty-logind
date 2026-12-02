BIN := sinty-logind
PREFIX ?= /usr
FOUNDATION ?= foundation
OUT ?= build
FOUNDATIONC ?= foundationc
SCRATCH ?= $(CURDIR)/.test

.PHONY: all build test check install clean

all: build

build:
	$(FOUNDATION) build . -o $(OUT)

test:
	rm -rf $(SCRATCH) && mkdir -p $(SCRATCH)
	python3 core/testdata/groups.py $(SCRATCH)/groups
	TMPDIR=$(SCRATCH) LOGIN_GROUPS=$(SCRATCH)/groups $(FOUNDATION) test .
	rm -rf $(SCRATCH)

check:
	$(FOUNDATIONC) format --check core && $(FOUNDATIONC) lint core
	$(FOUNDATIONC) format --check sinty-logind && $(FOUNDATIONC) lint sinty-logind

install: build
	install -Dm755 $(OUT)/$(BIN) $(DESTDIR)$(PREFIX)/libexec/$(BIN)
	install -Dm644 packaging/sinty-logind.service $(DESTDIR)$(PREFIX)/lib/systemd/system/sinty-logind.service
	install -Dm644 packaging/org.freedesktop.login1.conf $(DESTDIR)$(PREFIX)/share/dbus-1/system.d/org.freedesktop.login1.conf

clean:
	rm -rf $(OUT) $(SCRATCH)
