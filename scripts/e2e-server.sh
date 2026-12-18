#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Runs, in the foreground, the Permguard all-in-one built from the source PERMGUARD_CONTRACT pins,
# with its development configuration `config.local-<mode>.yml`: `mtls`, every Plane's listener
# asking for an attestation, or `tls`. Its ports are the configuration's, moved by
# E2E_PORT_OFFSET when another server holds them; its volume is <directory>/volume.
# Usage: scripts/e2e-server.sh <mtls|tls> <directory>, with E2E_SOURCE the checkout and
# E2E_BIN the directory holding the `permguard-all-in-one` built from it.
# Then scripts/e2e-ledger.sh <directory> publishes the ledger the end-to-end tests ask.
set -euo pipefail

mode="$1"
work="$2"
: "${E2E_SOURCE:?the permguard checkout at the commit PERMGUARD_CONTRACT names}"
: "${E2E_BIN:?the directory holding permguard-all-in-one built from it}"
case "$mode" in
  mtls | tls) ;;
  *) echo "the mode is mtls or tls" >&2; exit 64 ;;
esac
mkdir -p "$work"
offset="${E2E_PORT_OFFSET:-0}"
# Every port of the configuration, moved by the offset, and the volume under the directory.
OFFSET="$offset" WORK="$work" perl -pe \
  's/(127\.0\.0\.1|localhost):(5443|5444|5445|6443|7443|8443|9443|10443|11443)\b/$1.":".($2+$ENV{OFFSET})/ge; s{^working_dir: .*}{working_dir: $ENV{WORK}/volume}' \
  "$E2E_SOURCE/crates/permguard-all-in-one/config.local-${mode}.yml" > "$work/config.yml"
# The Data Plane's listener serves its attestation, `tls/data-plane.pem`, whose URI SAN is the Data
# Plane's identifier, so a client that expects it reaches it; its `public_url` is the address the
# client calls, which a DPoP proof names.
perl -0pi -e 's{^(dataPlane:\n.*?)(?=^  mirrors:)}{
  my $block = $1;
  $block =~ s{tls/server\.(pem|key)}{tls/data-plane.$1}g;
  $block =~ s{^(\s+)addr: 127\.0\.0\.1:(\d+)\n(?!\s+public_url)}{$1addr: 127.0.0.1:$2\n$1public_url: "https://localhost:$2"\n}gm;
  $block
}gsme' "$work/config.yml"
# Written whole, the offset first: scripts/e2e-ledger.sh reads them as soon as the mode exists.
echo "$offset" > "$work/offset.tmp" && mv "$work/offset.tmp" "$work/offset"
echo "$mode" > "$work/mode.tmp" && mv "$work/mode.tmp" "$work/mode"
cd "$work"
exec "$E2E_BIN/permguard-all-in-one" "$work/config.yml"
