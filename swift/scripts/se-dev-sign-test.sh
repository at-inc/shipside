#!/bin/sh
# End-to-end check of the Secure Enclave backend on this Mac: create a dev Secure Enclave key
# (no user-presence prompt), sign a test statement's signing digest with it, and verify the
# signature with ShipsideVerify's primitives. Removes the test key handle afterwards.
set -eu
cd "$(dirname "$0")/.."
LABEL="${1:-se-dev-test-$$}"
swift build --product shipside-signer >/dev/null
BIN="$(swift build --show-bin-path)/shipside-signer"
if [ -n "${SHIPSIDE_ADHOC_SIGN:-}" ]; then
  codesign -s - -f "$BIN"
fi
cleanup() { rm -f "$HOME/.shipside-signer/$LABEL.se-key" "$HOME/.shipside-signer/$LABEL.key.json"; }
trap cleanup EXIT
echo "== keygen --dev --label $LABEL"
"$BIN" keygen --dev --label "$LABEL"
echo "== pubkey --label $LABEL"
"$BIN" pubkey --label "$LABEL"
echo "== selftest --label $LABEL"
"$BIN" selftest --label "$LABEL"
