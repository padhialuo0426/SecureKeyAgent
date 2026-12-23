# SPDX-License-Identifier: Apache-2.0
# A signed copy keeps SwiftPM's original build product intact.
SIGN_IDENTITY ?= -
BIN := secure-key-agent
DEST := $(HOME)/.local/bin
STAGE := .build/signed/$(BIN)

.PHONY: release install test unit integration keychain test-auth
release:
	swift build -c release
	mkdir -p .build/signed
	install -m 700 "$$(swift build -c release --show-bin-path)/$(BIN)" "$(STAGE)"
	/usr/bin/codesign --force --sign "$(SIGN_IDENTITY)" --identifier local.SecureKeyAgent --options runtime --timestamp=none "$(STAGE)"
	/usr/bin/codesign --verify --strict --verbose=2 "$(STAGE)"
	"$(STAGE)" security-status > .build/signed/status.txt
	cat .build/signed/status.txt
	grep -q '^Hardened Runtime: enabled$$' .build/signed/status.txt

install: release
	@set -eu; mkdir -p "$(DEST)" "$(HOME)/.local/share"; \
	tmp=$$(mktemp "$(DEST)/.secure-key-agent.XXXXXX"); \
	trap 'test ! -e "$$tmp" || unlink "$$tmp"' EXIT; \
	install -m 700 "$(STAGE)" "$$tmp"; \
	/usr/bin/codesign --verify --strict "$$tmp"; \
	mv "$$tmp" "$(DEST)/$(BIN)"
	"$(DEST)/$(BIN)" security-status

test: unit integration

unit:
	swift test

integration:
	swift Tests/Integration.swift

keychain: release
	swift Tests/Keychain.swift

test-auth: release
	swift Tests/Keychain.swift --interactive

.PHONY: app
app: release
	sh Scripts/package-app.sh "$(SIGN_IDENTITY)"
