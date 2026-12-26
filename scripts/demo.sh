#!/bin/sh
# Experimental. Not audited. Not for production use.
#
# The four drills: permissive and strict, each with and without an overlap step.
# Offline, on 127.0.0.1. Extra arguments go to `swapbench drill`.
set -eu
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=go1.27.3 GOPROXY=off GOFLAGS=-mod=readonly
p=policies
exec go run ./cmd/swapbench drill \
  --from "$p/baseline.yaml" --to "$p/mlkem768-withdrawn.yaml" \
  --from "$p/strict-baseline.yaml" --to "$p/strict-mlkem768-withdrawn.yaml" \
  --from "$p/baseline.yaml" --overlap "$p/overlap.yaml" --to "$p/mlkem768-withdrawn.yaml" \
  --from "$p/strict-baseline.yaml" --overlap "$p/strict-overlap.yaml" --to "$p/strict-mlkem768-withdrawn.yaml" \
  "$@"
