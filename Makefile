# SPDX-License-Identifier: Apache-2.0
SIGN_IDENTITY ?= -

.PHONY: app preview dmg release unit integration test test-app keychain test-auth pre-release
app:
	sh Scripts/Build/package-app.sh "$(SIGN_IDENTITY)" manager

preview:
	swift build -c release
	sh Scripts/Build/package-app.sh "$(SIGN_IDENTITY)" preview

dmg: app
	sh Scripts/Release/package-dmg.sh "$(SIGN_IDENTITY)"

release: dmg
	sh Scripts/Release/sign-update.sh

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

.PHONY: sign-update
sign-update:
	sh Scripts/Release/sign-update.sh

.PHONY: test-update
test-update:
	SKA_TEST_PACKAGED_UPDATE=1 swift test --filter packagedUpdateRoundTrip

pre-release:
	SIGN_IDENTITY="$(SIGN_IDENTITY)" sh Scripts/Checks/pre-release.sh
