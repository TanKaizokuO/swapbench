# Experimental. Not audited. Not for production use.

export GOTOOLCHAIN = go1.27.3
OFFLINE = GOPROXY=off GOFLAGS=-mod=readonly

.PHONY: setup check

# Needs the network once. Everything after this runs offline.
setup:
	go mod download

check:
	@files="$$($(OFFLINE) "$$(go env GOROOT)/bin/gofmt" -l .)"; \
	  if [ -n "$$files" ]; then echo "gofmt needed: $$files"; exit 1; fi
	$(OFFLINE) go vet ./...
	$(OFFLINE) go test -race -count=1 ./...
