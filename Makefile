# SPDX-License-Identifier: Apache-2.0
SIGN_IDENTITY ?= -

.PHONY: app preview dmg release unit integration test test-app keychain test-auth
app:
	sh Scripts/Build/package-app.sh "$(SIGN_IDENTITY)" manager

preview:
	swift build -c release
	sh Scripts/Build/package-app.sh "$(SIGN_IDENTITY)" preview

dmg: app
	sh Scripts/Release/package-dmg.sh "$(SIGN_IDENTITY)"

release: dmg

unit:
	swift test

integration:
	swift Tests/Integration/Services.swift

test: unit integration

test-app: app
	swift Tests/Integration/Services.swift --bundled

keychain: preview
	swift Tests/Integration/Keychain.swift

test-auth: preview
	swift Tests/Integration/Keychain.swift --interactive
