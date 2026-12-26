# SwapBench: agent guide

Changes one line of a TLS key exchange policy and measures what happens on two TLS stacks.
Experimental. Not audited. Not for production use.
The plan is `../BUILD_PLAN.md` sections 3 and 5. Read the last entry of `docs/build-log.md` first.

## Commands
- `make setup`: download the modules (network, once). Tests also need Node with OpenSSL 3.5 or later at
  `/usr/bin/node`, or set `SWAPBENCH_NODE`.
- `make check`: gofmt, go vet, `go test -race -count=1 ./...` (no cached results: the tests run Node). Must pass offline before a phase is done.
- `make demo`: the four drills on loopback, one table. `make drill`: the same, and rewrites
  `docs/results/drill.json` and `docs/drill.md`. The drills are listed in `scripts/demo.sh`.
  A test ties the README's table and byte counts to the result file.
- `go run ./cmd/swapbench matrix|drill`: see `--help`.
- `go run ./cmd/swapbench doctor`: versions and the groups each backend really negotiates.
- `go run ./cmd/swapbench compile POLICY --backend go|openssl`: native settings and what they cannot express.

## Layout
- `cmd/swapbench/`: the command line. `internal/`: the packages. `policies/`: policy files. `docs/`: the build log, the drill page and the measured results.
- `backends/openssl-node/agent.mjs`: the openssl backend, one JSON object per line on stdin and stdout.
  It is embedded in the binary.
- The `openssl` backend is OpenSSL reached through Node's `tls` module. It is not nginx. Say so in the
  README and in every table.

## Safety rules
- Connect only to servers the program or test started itself, on `127.0.0.1`, port 0.
- Never turn off certificate checks. Each run makes its own test CA.
- Never write a private key to the repository, a file or a log.
- Never implement a cryptographic primitive. Go standard library and OpenSSL only.
- Child processes must end with the parent, also after a crash or a kill.
- Every message to or from a child has a size limit and a time limit.
- Never weaken or delete a test to get a pass. Results are reported as measured, with version and date.
- Do not push or add a remote without the owner's approval.
