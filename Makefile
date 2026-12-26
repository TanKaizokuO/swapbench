# Experimental. Not audited. Not for production use.

export GOTOOLCHAIN = go1.27.3
OFFLINE = GOPROXY=off GOFLAGS=-mod=readonly

.PHONY: setup check demo drill

# Needs the network once. Everything after this runs offline.
setup:
	go mod download

check:
	@files="$$($(OFFLINE) "$$(go env GOROOT)/bin/gofmt" -l .)"; \
	  if [ -n "$$files" ]; then echo "gofmt needed: $$files"; exit 1; fi
	$(OFFLINE) go vet ./...
	$(OFFLINE) go test -race -count=1 ./...

# Every step of the four drills, measured on 127.0.0.1. Prints one table.
demo:
	./scripts/demo.sh

# The same, and rewrites docs/results/drill.json and docs/drill.md.
drill:
	./scripts/demo.sh --json docs/results/drill.json --md docs/drill.md
