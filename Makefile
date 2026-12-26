# Experimental. Not audited. Not for production use.

export GOTOOLCHAIN = go1.27.3
OFFLINE = GOPROXY=off GOFLAGS=-mod=readonly

.PHONY: setup check drill

# Needs the network once. Everything after this runs offline.
setup:
	go mod download

check:
	@files="$$($(OFFLINE) "$$(go env GOROOT)/bin/gofmt" -l .)"; \
	  if [ -n "$$files" ]; then echo "gofmt needed: $$files"; exit 1; fi
	$(OFFLINE) go vet ./...
	$(OFFLINE) go test -race -count=1 ./...

# Every step of the rollout, measured on 127.0.0.1. Rewrites docs/results/drill.json and docs/drill.md.
drill:
	$(OFFLINE) go run ./cmd/swapbench drill \
	  --from policies/baseline.yaml --to policies/mlkem768-withdrawn.yaml \
	  --from policies/strict-baseline.yaml --to policies/strict-mlkem768-withdrawn.yaml \
	  --json docs/results/drill.json --md docs/drill.md
