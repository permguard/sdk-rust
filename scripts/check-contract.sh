#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Checks that this SDK's copies of Permguard's contracts are those of the commit or release
# PERMGUARD_CONTRACT names: `proto/pdp.proto`, byte for byte once the language's own `option` lines
# are left out, the shared vectors under `tests/vectors/` and the registry of stable codes,
# `tests/contracts/codes.json`, byte for byte (BUG-0077).
# Usage: scripts/check-contract.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
ref="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
base="https://raw.githubusercontent.com/permguard/permguard/${ref}/contracts"
pinned="$(mktemp)"
trap 'rm -f "$pinned"' EXIT

curl -fsSL "$base/proto/permguard/data/v1/pdp.proto" -o "$pinned"
if ! grep -v '^option ' "$root/proto/pdp.proto" | diff -u "$pinned" -; then
  echo "proto/pdp.proto is not the pdp.proto of Permguard ${ref}: copy it again and regenerate" >&2
  exit 1
fi
for vectors in identifiers.json selectors.json dpop.json; do
  curl -fsSL "$base/vectors/$vectors" -o "$pinned"
  if ! diff -u "$pinned" "$root/tests/vectors/$vectors"; then
    echo "tests/vectors/$vectors is not the one of Permguard ${ref}: copy it again" >&2
    exit 1
  fi
done
curl -fsSL "$base/codes.json" -o "$pinned"
if ! diff -u "$pinned" "$root/tests/contracts/codes.json"; then
  echo "tests/contracts/codes.json is not the one of Permguard ${ref}: copy it again" >&2
  exit 1
fi
echo "proto/pdp.proto, tests/vectors and tests/contracts are the contracts of Permguard ${ref}"
