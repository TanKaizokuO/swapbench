# Build log

## S0: scaffold and backend check (2026-12-26): DONE

Acceptance:
- `make check`: pass.
- `go run ./cmd/swapbench doctor`: exit 0. Go go1.27.3 and OpenSSL 3.5.10 (through Node v24.24.0) each
  negotiated 3 hybrid groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) and 4 classical
  groups (X25519, secp256r1, secp384r1, secp521r1).

Deviations and decisions:
- The module path is `swapbench`: there is no remote yet.
- `internal/backend/cert.go` (listed under S2) is made now, because doctor measures with real handshakes.
- `internal/policy/groups.go` holds the group table, which doctor needs before S1. Pure ML-KEM groups are
  left out: they are neither hybrid nor classical.
- Doctor also exits 1 when a backend does not negotiate all three hybrid groups.
- A child gets only `PATH` and `LANG` as environment, so that `NODE_OPTIONS`, `OPENSSL_CONF` or
  `NODE_TLS_REJECT_UNAUTHORIZED` cannot change a measurement or turn certificate checks off.
- One `make check` and one `doctor` run were started while the CPU package sensor read 87 C, against the
  75 C limit of this session. Later runs were gated on the sensor.

## S1: policy file and compiler (2026-12-26): DONE

Acceptance:
- `make check`: pass.
- `go run ./cmd/swapbench compile policies/baseline.yaml --backend go`: exit 0, `unexpressible` says that
  Go ignores the order of `CurvePreferences`.

What the backends cannot express:
- `go`: the preference order (with two or more groups).
- `openssl`: the order binds only a server. With `min_tls: "1.2"`, `ecdhCurve` also does not govern
  static RSA (measured once by hand here; S2 adds a test).

Decisions:
- `openssl` joins groups with `/`, not `:`. Measured on OpenSSL 3.5.10: a server with
  `SecP384r1MLKEM1024:X25519` negotiates X25519 with a client offering `X25519:SecP384r1MLKEM1024`,
  although both support the hybrid. With `/` it negotiates the hybrid. A `:` list would not express the
  policy's order.
- `require_hybrid` with `min_tls: "1.2"` is an error: TLS 1.2 has no hybrid groups.
- `version`, `groups` and `min_tls` are required; `forbidden` and `require_hybrid` default to empty and
  false. A second YAML document is an error.
- Pure ML-KEM groups are unknown groups to a policy.
- YAML is `go.yaml.in/yaml/v3` v3.0.6, the maintained fork of `gopkg.in/yaml.v3`.
- New golden files are written with `go test ./internal/compile -update`.

## S2: backend agents (2026-12-26): DONE

Acceptance:
- `make check`: pass, also in a fresh clone.
- `go test -race ./internal/backend -run TestPairs -v`: pass. All 4 client and server pairings (go and
  openssl each way) negotiate X25519MLKEM768 over TLSv1.3. All 4 give `handshake_failure` for a
  hybrid-only client against an X25519-only server.

Measured here (go1.27.3, OpenSSL 3.5.10 through Node v24.24.0), each held by a test:
- Go takes its own order whatever the list says, for all 21 pairs of the 7 groups.
- An OpenSSL server follows a `/` list, with either client. With `:` lists it can drop to X25519 although
  both sides support a hybrid.
- With `minVersion: TLSv1.2` and an RSA certificate, an OpenSSL server limited to X25519MLKEM768 accepts a
  static RSA connection with no group.

Decisions:
- A server writes `ok` after its handshake and the client waits for it, so a success means that both sides
  finished. `duration_ms` ends when the client's handshake does.
- `Result` also has `detail`, the stack's own error text, for every failure. A certificate that does not
  verify is `other`, not `handshake_failure`.
- Go errors are classed by their text: crypto/tls does not export the type of a TCP alert.
- Any broken, late or oversized exchange with the agent kills it; later calls return the same error.
- Against leftover children: stdin end of file, and on Linux the parent death signal and a process group.
  Outside Linux only the first works, so a stuck agent could survive there.
- `agent.mjs` is embedded in the binary. `internal/backend/probe.mjs` of S0 is gone: doctor now measures
  through `Serve` and `Dial`, and the fake Node in the tests speaks the agent protocol.
- S2 is above the plan's guide of about 10 files or 30 edits, mostly tests.
- The lifecycle tests are Linux only (`/proc`, `pidfd`).
- `make check` runs the tests with `-count=1`: Go does not know that they depend on the Node binary.

## S3: matrix and observer (2026-12-26): DONE

Acceptance:
- `make check`: pass.
- `go run ./cmd/swapbench matrix --server-policy policies/baseline.yaml --client-policy policies/baseline.yaml`:
  exit 0, 4 `hybrid` cells, all X25519MLKEM768, 5 connections each. No Node process left.

Decisions:
- The handshake byte count ends with the client's first TLS record of type application_data (its encrypted
  Finished or alert). What a server sends after that, such as session tickets and the test's `ok` line, is
  left out. TLS 1.2 framing is not handled: the two backends always negotiate TLS 1.3 with each other.
- A cell is `unstable` when its repeats differ in outcome, group or error class. Byte counts and durations may
  differ between repeats (the ECDSA signature length varies), so they do not make a cell unstable.
- An unstable cell has no medians. All runs stay in the JSON file.
- The Markdown goes to stdout and `--out` writes the JSON. Durations are only in the JSON.
- A server that refuses its settings makes a `failed` cell with `config_rejected`.

## S4: the swap drill (2026-12-26): DONE

Acceptance:
- `make check`: pass.
- `make drill`: exit 0, writes `docs/results/drill.json` and `docs/drill.md`. No Node process left.
- A backend that keeps the old group list makes the drill exit 1 (`TestAForbiddenGroupMakesTheDrillExit1`).

Measured, 4 pairings per stage, 5 connections each, no unstable cell:
- Permissive: mid-rollout (either side first) all 4 pairings connect with X25519, silently classical.
- Strict: mid-rollout all 4 pairings fail with `handshake_failure`.
- Both: before is X25519MLKEM768, after is SecP384r1MLKEM1024. This is what the plan expected.

Decisions:
- One run takes several drills: `--from OLD --to NEW` repeats.
- `servers-first` and `clients-first` are two alternative orders, not consecutive steps.
- A drill refuses a new policy that forbids no group: its check would be empty.
- The forbidden check reads every connection of the last stage. A connection that reports no group fails it.
- "Silently classical" means classical where the same pairing was hybrid before.
- A test keeps `docs/drill.md` equal to what `docs/results/drill.json` renders to.

## S5: overlap step, demo and README (2026-12-26): DONE

Acceptance:
- `make check`: pass.
- `make demo`: exit 0, one table for the four drills, offline.

Measured: both overlap drills (permissive and strict) have no broken and no silently classical pairing in
any of their 7 stages. The withdrawn group stays in use during the overlap: all 4 pairings while one side
has it, and the Go client and Go server pairing when both do (Go ignores the order, so the plan's "new
group first" does not move it).

Decisions:
- Two overlap policies, `overlap.yaml` (with the X25519 fallback) and `strict-overlap.yaml`, so that each
  of the permissive and strict drills also runs with an overlap.
- With an overlap a drill has 7 stages; every side has the overlap before any side gets the new policy.
- `make demo` and `make drill` share `scripts/demo.sh`, the one list of drills.
- The page has a handshake size table from the strict drill, where each side offers one group.
- HelloRetryRequest is not recorded; the README says it is inferred from the byte count.
- `PQBlocks/crypto-agility` was not read or run here; the README takes its description from plan section 2.1.
- Tests tie the README's table, versions and byte counts, and `docs/drill.md`, to
  `docs/results/drill.json`.
