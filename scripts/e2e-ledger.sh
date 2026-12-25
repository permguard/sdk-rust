#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Waits for the all-in-one scripts/e2e-server.sh runs in <directory>, then publishes the ledger
# `e2e/policies`, which permits `User:alice` to `read` and nothing else: the development
# administrator, `authority-admin` at the Authority Plane, attaches `zone-manager` on the Control
# Plane to its own identity and creates the zone, and the development developer creates the ledger
# and applies the policy, each proved by its certificate, which the development Identity Source
# `local` vouches for. Waits until the Data Plane serves it, then prints the variables
# tests/e2e.rs reads.
# Usage: scripts/e2e-ledger.sh <directory>, with E2E_BIN holding the `permguard` CLI.
set -euo pipefail

work="$1"
: "${E2E_BIN:?the directory holding the permguard CLI}"
# scripts/e2e-server.sh, started in the background just before, writes the mode and the offset
# before it starts the server: wait for them rather than race it.
for _ in $(seq 1 60); do
  [[ -s "$work/mode" && -s "$work/offset" ]] && break
  sleep 1
done
[[ -s "$work/mode" && -s "$work/offset" ]] || { echo "scripts/e2e-server.sh never started in $work" >&2; exit 1; }
mode="$(cat "$work/mode")"
offset="$(cat "$work/offset")"
tls="$work/volume/tls"
platform="https://localhost:$((11443 + offset))"
# The Control and Data Planes are reached at `https://localhost:<port>`, their `public_url`, the
# name their credentials hold beside their identifiers, which the CLI proves.
control="https://localhost:$((6443 + offset))"
data="https://localhost:$((7443 + offset))"
authority="https://localhost:$((8443 + offset))"
identifiers="permguard://cluster.local/global/default"
export HOME="$work/home"
mkdir -p "$HOME"

# Ready once the Platform Plane, the Authority Plane and the Data Plane answer.
ready() {
  [[ -f "$tls/developer.pem" ]] &&
    curl -fsS --cacert "$tls/ca.pem" "$platform/.well-known/permguard-platform" > /dev/null 2>&1 &&
    curl -fsS --cacert "$tls/ca.pem" "$authority/.well-known/oauth-authorization-server" > /dev/null 2>&1 &&
    curl -sS --cacert "$tls/ca.pem" "$data/.well-known/permguard-pdp-v1-configuration" > /dev/null 2>&1
}
for _ in $(seq 1 120); do
  if ready; then
    break
  fi
  sleep 1
done

as() {
  local who="$1"
  shift
  "$E2E_BIN/permguard" --platform "$identifiers/platform-plane" --platform-endpoint "$platform" \
    --platform-anchor "$tls/ca.pem" --tls-ca-file "$tls/ca.pem" \
    --credential-cert "$tls/$who.pem" --credential-key "$tls/$who.key" "$@" < /dev/null
}
on_control=(--control-plane "$identifiers/control-plane/local" --control-endpoint "$control")

as administrator authority identities permissions attach administrator --tenant administration \
  --resource "$identifiers/control-plane/local" --permission 'zone-manager@plane/control/*' > /dev/null
as administrator "${on_control[@]}" zones create e2e > /dev/null
as developer "${on_control[@]}" ledgers create policies --zone e2e > /dev/null

workspace="$work/workspace"
rm -rf "$workspace"
mkdir -p "$workspace"
as developer -w "$workspace" init policies --language cedar > /dev/null
cat > "$workspace/cedar/policies.cedar" <<'CEDAR'
@alias("alice-reads")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource
);
CEDAR
as developer -w "$workspace" remote add origin "$identifiers/control-plane/local" --url "$control" > /dev/null
ledger="origin/tenants/application/profile/native/zones/e2e/ledgers/policies"
identity="$(as developer -w "$workspace" checkout "$ledger" 2>&1 | grep -o 'sha256:[0-9a-f]*' | head -1 || true)"
as developer -w "$workspace" --accept-identity "$identity" checkout "$ledger" > /dev/null
as developer -w "$workspace" apply -m "e2e policies" > /dev/null

# Served once the Data Plane mirrored the ledger.
for _ in $(seq 1 120); do
  if as developer --data-plane "$identifiers/data-plane/local" --data-endpoint "$data" -w "$workspace" \
    check --zone e2e --ledger policies --subject User:alice --action read --resource Document:d > /dev/null 2>&1; then
    break
  fi
  sleep 1
done

cat <<VARS
E2E_HTTP=$data
E2E_GRPC=grpcs://localhost:$((7443 + offset))
E2E_RESOURCE=$identifiers/data-plane/local
E2E_PLATFORM=$platform
E2E_TLS=$tls
E2E_LISTENER=$mode
VARS
