#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Mandatory pre-release verification gate. Fails closed on any regression.
set -eu

echo "=== [1/4] Unit & UI Regression Tests (swift test) ==="
swift test

echo "=== [2/4] Production Release App + DMG + Bundle Verification (make dmg) ==="
make dmg SIGN_IDENTITY="${SIGN_IDENTITY:--}"

echo "=== [3/4] Bundled End-to-End Integration Suite (Services.swift --bundled) ==="
swift Tests/Integration/Services.swift --bundled

echo "=== [4/4] Signed OTA Update & Rollback Verification (packagedUpdateRoundTrip) ==="
SKA_TEST_PACKAGED_UPDATE=1 swift test --filter packagedUpdateRoundTrip

echo ""
echo "ALL PRE-RELEASE REGRESSION CHECKS PASSED."
