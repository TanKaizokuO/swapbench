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
