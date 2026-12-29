#!/bin/bash
# Tries the whole VPN on this Mac for real, with a pretend server inside the test, so nothing is sent out.
# It needs your password once, and interrupts the internet for about two minutes. Afterwards everything
# is as it was; the test checks that too.
set -euo pipefail
cd "$(dirname "$0")/.."
swift build --build-tests
sudo -v
( while sleep 20; do sudo -n true 2>/dev/null || exit; done ) &     # keeps the password valid until the end
trap 'kill %1 2>/dev/null' EXIT
result=build/real-vpn-test.txt
mkdir -p build
if REAL_VPN=1 swift test --skip-build --filter RealVPNTests 2>&1 | tee "$result" | grep -E "error:|passed|failed|skipped" | grep -v "Test Suite"; then :; fi
grep -E "Executed [1-9]" "$result" | tail -1
