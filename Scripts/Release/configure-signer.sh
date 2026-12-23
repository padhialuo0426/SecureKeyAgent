#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Accept a public key only. No credential or agent access is needed at build time.
set -eu
test "$#" = 1 && test -f "$1" || { echo "Supply a dedicated OpenSSH public key file" >&2; exit 1; }
key=$(awk 'NR == 1 && $1 ~ /^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa)$/ && $2 ~ /^[a-zA-Z0-9+\/=]+$/ {print $1, $2}' "$1")
test -n "$key" || { echo "Expected a single OpenSSH public key" >&2; exit 1; }
printf '%s\n' "$key" | /usr/bin/ssh-keygen -lf -
gitKey=$(git config --get user.signingkey || true)
if [ -f "$gitKey.pub" ]; then gitKey="$gitKey.pub"; fi
if [ -f "$gitKey" ] && [ "$key" = "$(awk 'NR==1 {print $1,$2}' "$gitKey")" ]; then
  echo "Choose a dedicated update signer separate from Git" >&2
  exit 1
fi
printf 'securekeyagent-release namespaces="securekeyagent-update-v1" %s\n' "$key" >Resources/Updates/allowed_signers
