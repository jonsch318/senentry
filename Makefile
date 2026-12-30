PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
DESTDIR ?=
USER_BINDIR ?= $(HOME)/.local/bin
BINARY := senentry
RELEASE_BIN := target/release/$(BINARY)
MODE ?= yubikey

.PHONY: all build test check clean install uninstall install-user uninstall-user demo

all: build

build:
	cargo build --release

test:
	cargo test --workspace

check:
	cargo clippy --workspace --all-targets -- -D warnings

install:
	@if [ ! -f "$(RELEASE_BIN)" ]; then \
		echo "Error: $(RELEASE_BIN) not found. Run 'make' first (without sudo)."; \
		exit 1; \
	fi
	install -Dm755 $(RELEASE_BIN) $(DESTDIR)$(BINDIR)/$(BINARY)
	@echo ""
	@echo "Installed to $(DESTDIR)$(BINDIR)/$(BINARY)"
	@echo "To enable in GnuPG, add this line to ~/.gnupg/gpg-agent.conf:"
	@echo "    pinentry-program $(BINDIR)/$(BINARY)"
	@echo "Then reload gpg-agent:"
	@echo "    gpgconf --kill gpg-agent"

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(BINARY)

install-user: build
	install -Dm755 $(RELEASE_BIN) $(USER_BINDIR)/$(BINARY)
	@echo ""
	@echo "Installed to $(USER_BINDIR)/$(BINARY)"
	@echo "To enable in GnuPG, add this line to ~/.gnupg/gpg-agent.conf:"
	@echo "    pinentry-program $(USER_BINDIR)/$(BINARY)"
	@echo "Then reload gpg-agent:"
	@echo "    gpgconf --kill gpg-agent"

uninstall-user:
	rm -f $(USER_BINDIR)/$(BINARY)

demo: build
	./$(RELEASE_BIN) --demo $(MODE)

clean:
	cargo clean
