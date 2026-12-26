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
