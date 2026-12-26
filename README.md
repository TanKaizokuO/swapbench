# SwapBench

Experimental. Not audited. Not for production use.

What happens to your connections while you withdraw a TLS key exchange group? SwapBench takes a
policy file, compiles it for two TLS stacks, and measures every client and server pairing at each
step of the rollout: which connections stay hybrid, which become classical without any error, and
which break.

The rehearsed change is "ML-KEM-768 must be withdrawn": the new policy drops `X25519MLKEM768` and
`SecP256r1MLKEM768` and uses `SecP384r1MLKEM1024`. The two stacks are Go's `crypto/tls` and
`openssl`, which here means **OpenSSL reached through Node's `tls` module. It is not nginx.**

## What it measured

Measured 2026-12-26 on linux/amd64 with go1.27.3 and Node v24.24.0 (OpenSSL 3.5.10), on loopback,
5 connections per pairing and stage. Every connection is in
[docs/results/drill.json](docs/results/drill.json); [docs/drill.md](docs/drill.md) shows each pairing.

| drill | stage | servers | clients | connect | hybrid | silently classical | broken | unstable | withdrawn group used |
|---|---|---|---|---:|---:|---:|---:|---:|---:|
| permissive | before | old | old | 4 of 4 | 4 | 0 | 0 | 0 | 4 |
| permissive | servers-first | new | old | 4 of 4 | 0 | 4 | 0 | 0 | 0 |
| permissive | clients-first | old | new | 4 of 4 | 0 | 4 | 0 | 0 | 0 |
| permissive | after | new | new | 4 of 4 | 4 | 0 | 0 | 0 | 0 |
| strict | before | old | old | 4 of 4 | 4 | 0 | 0 | 0 | 4 |
| strict | servers-first | new | old | 0 of 4 | 0 | 0 | 4 | 0 | 0 |
| strict | clients-first | old | new | 0 of 4 | 0 | 0 | 4 | 0 | 0 |
| strict | after | new | new | 4 of 4 | 4 | 0 | 0 | 0 | 0 |
| permissive with overlap | before | old | old | 4 of 4 | 4 | 0 | 0 | 0 | 4 |
| permissive with overlap | overlap-servers-first | overlap | old | 4 of 4 | 4 | 0 | 0 | 0 | 4 |
| permissive with overlap | overlap-clients-first | old | overlap | 4 of 4 | 4 | 0 | 0 | 0 | 4 |
| permissive with overlap | overlap | overlap | overlap | 4 of 4 | 4 | 0 | 0 | 0 | 1 |
| permissive with overlap | new-servers-first | new | overlap | 4 of 4 | 4 | 0 | 0 | 0 | 0 |
| permissive with overlap | new-clients-first | overlap | new | 4 of 4 | 4 | 0 | 0 | 0 | 0 |
| permissive with overlap | after | new | new | 4 of 4 | 4 | 0 | 0 | 0 | 0 |
| strict with overlap | before | old | old | 4 of 4 | 4 | 0 | 0 | 0 | 4 |
| strict with overlap | overlap-servers-first | overlap | old | 4 of 4 | 4 | 0 | 0 | 0 | 4 |
| strict with overlap | overlap-clients-first | old | overlap | 4 of 4 | 4 | 0 | 0 | 0 | 4 |
| strict with overlap | overlap | overlap | overlap | 4 of 4 | 4 | 0 | 0 | 0 | 1 |
| strict with overlap | new-servers-first | new | overlap | 4 of 4 | 4 | 0 | 0 | 0 | 0 |
| strict with overlap | new-clients-first | overlap | new | 4 of 4 | 4 | 0 | 0 | 0 | 0 |
| strict with overlap | after | new | new | 4 of 4 | 4 | 0 | 0 | 0 | 0 |

A count is out of 4 pairings (2 client stacks times 2 server stacks). *Silently classical* was hybrid
before and now connects without ML-KEM. *Withdrawn group used* counts pairings that still connected
with a group the new policy forbids. `servers-first` and `clients-first` are the two possible orders,
not consecutive steps.

- **With an X25519 fallback, nothing breaks and every pairing loses ML-KEM** while only one side has
  the new policy. No error tells you.
- **Hybrid only, every pairing fails** with `handshake_failure` while only one side has the new policy.
- **An overlap step avoids both.** First give every side a policy that allows the old and the new
  hybrid, then remove the old one. No pairing broke or became classical. The cost: the group you are
  withdrawing stays usable until the overlap ends.
- **The overlap does not move all traffic off the old group.** With both sides on the overlap, the Go
  client and Go server pairing still used `X25519MLKEM768`, although the policy lists it second. Go
  ignores the order of `CurvePreferences`. Only removing the group ended its use.
- **The overlap can cost bytes and, it appears, a round trip.** The Go client to OpenSSL server
  pairing sent 1537 bytes before and 3411 bytes with both sides on the permissive overlap. That is
  what a second ClientHello after a HelloRetryRequest looks like: the server asks for a group the
  client sent no key share for. SwapBench does not record the HelloRetryRequest itself.

No claim about speed follows from any of this.

## Set up and run

Needs Go (the toolchain, 1.27.3, is downloaded by Go itself) and a Node built with OpenSSL 3.5 or
later: `/usr/bin/node` by default, or set `SWAPBENCH_NODE`. Developed and tested on Linux.

```sh
make setup   # once, needs the network: Go modules
make check   # offline: format, vet, tests
make demo    # offline: the four drills, one table
make drill   # the same, and rewrites docs/results/drill.json and docs/drill.md
```

```sh
go run ./cmd/swapbench doctor    # versions, and the groups each stack really negotiates
go run ./cmd/swapbench compile policies/baseline.yaml --backend openssl
go run ./cmd/swapbench matrix --server-policy policies/mlkem768-withdrawn.yaml \
  --client-policy policies/baseline.yaml --out matrix.json
go run ./cmd/swapbench drill --from policies/baseline.yaml --overlap policies/overlap.yaml \
  --to policies/mlkem768-withdrawn.yaml
```

`drill` exits 1 if a connection of the last stage still uses a group the new policy forbids, or
reports no group.

## Policy file

```yaml
version: 1
groups: [X25519MLKEM768, X25519]   # preference order
forbidden: []
require_hybrid: false
min_tls: "1.3"
```

Unknown fields and groups are errors. `compile` prints each stack's own settings and, under
`unexpressible`, what that stack cannot enforce. The two that matter most:

- **Go ignores the order of `CurvePreferences`.** A policy can only leave a group out.
- **OpenSSL lists are written with `/`, not `:`.** Measured with OpenSSL 3.5.10 through Node
  v24.24.0: a server with `SecP384r1MLKEM1024:X25519` negotiated X25519 with a client offering
  `X25519:SecP384r1MLKEM1024`, although both support the hybrid. With `/` the server keeps the
  policy's order. If your configuration uses `:`, check what your server really negotiates
  ([details](docs/limitations.md#the-openssl-group-list)).

## How it works

Each run makes a throwaway test CA in memory and starts its own servers on `127.0.0.1`. Clients
verify the certificate. The OpenSSL side is a Node child process
([agent.mjs](backends/openssl-node/agent.mjs)). A small relay between client and server counts the
bytes of each handshake. A pairing whose repeats disagree is reported as `unstable`, never averaged.

## Not an agility score

SwapBench gives no score. [PQBlocks/crypto-agility](https://github.com/PQBlocks/crypto-agility)
implements one, the CARS score of ePrint 2026/1467; it was not run here. A score assesses how ready a
system is to change algorithms. SwapBench only reports what connections did while one was changed.

## Limitations

Two stacks, one version of each, fresh handshakes on loopback. Read
[docs/limitations.md](docs/limitations.md) before drawing a conclusion about your own systems.

## Future work

- **Real servers and proxies.** Add backends for nginx, Envoy and HAProxy, which read their own
  configuration. None of them has been tested.
- **Real networks.** Run the drills beyond loopback, with loss, MTU limits and middleboxes in the path,
  where larger hybrid handshakes may fail.

MIT license.

## License

[MIT](LICENSE).
