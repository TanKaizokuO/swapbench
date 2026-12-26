# Limitations

Experimental. Not audited. Not for production use. This is a portfolio and learning project.

## What was tested

- Two stacks: Go `crypto/tls` (go1.27.3) and OpenSSL 3.5.10 through the `tls` module of Node
  v24.24.0. **The `openssl` backend is not nginx**, Envoy, HAProxy or the `openssl` command. They
  read their own configuration and were not tested.
- One version of each. Another version may choose differently.
- Loopback only: no network, proxy, load balancer or middlebox, no loss and no MTU. Larger hybrid
  handshakes can fail on real networks in ways this cannot show.
- Fresh TLS 1.3 handshakes only. Session resumption, 0-RTT and pre-shared keys were not tested.
- Only the key exchange changes. Certificates and signatures stay classical (ECDSA P-256).
- No performance claim. The durations in the result files come from one machine on loopback.

## The rollout model

- A stage changes all servers or all clients at once. A real fleet is mixed for a while; each of its
  connections is then in one of the measured states, but how many are in which is not modelled.
- Each side has one policy per stage. Third-party clients you cannot change are not modelled: the
  overlap result holds only if every client and server gets the overlap before any of them gets the
  new policy.
- The forbidden-group check reads the connections of the last stage that SwapBench made. It says
  nothing about other clients of a real server.

## What a policy cannot express

`swapbench compile` lists these under `unexpressible`.

- **Go ignores the order of `CurvePreferences`** (documented in `crypto/tls`). A server takes a
  hybrid before a classical group, and among those one the client sent a key share for. In the
  overlap drills this kept the Go client and Go server pairing on `X25519MLKEM768` until that group
  was removed. SwapBench does not work around it.
- With `min_tls: "1.2"`, the OpenSSL group list does not reach static RSA: with an RSA certificate, a
  server limited to `X25519MLKEM768` still accepted a TLS 1.2 connection with no group (held by
  `TestTLS12StaticRSAHasNoGroup`).
- Pure ML-KEM groups are not known to the tool: they are neither hybrid nor classical.

## The OpenSSL group list

OpenSSL 3.5 lets a list separate groups with `:` or with `/`. Groups joined by `:` form one tuple and
count as equally preferred; the server then takes one the client sent a key share for.

Measured with OpenSSL 3.5.10 through Node v24.24.0 on 2026-12-26, held by
`TestOpenSSLServerKeepsTheOrder`:

| server list | client list | negotiated |
|---|---|---|
| `SecP384r1MLKEM1024:X25519` | `X25519:SecP384r1MLKEM1024` | X25519 |
| `SecP384r1MLKEM1024/X25519` | `X25519/SecP384r1MLKEM1024` | SecP384r1MLKEM1024 |

The first row is a silent classical connection between two sides that both support a hybrid.
SwapBench writes `/`, because that is what a policy's preference order means. The price is a
HelloRetryRequest, one more round trip, when the client sent no share for the group the server
prefers. **The drill results are for `/` lists.** A deployment that uses `:` lists can behave worse.

## The measurement

- Byte counts are TCP payload up to the client's first encrypted record (its Finished, or its alert).
  Session tickets and the test's own confirmation are left out. TLS 1.2 framing is not handled.
- The test chain is one small ECDSA certificate, so real handshakes are larger.
- HelloRetryRequest is not recorded. Where a note mentions one, it is inferred from the byte count.
- An error class for Go comes from the error text, because `crypto/tls` does not export the type.
- A child Node process dies with its parent through Linux features. Elsewhere only closing its input
  ends it.
