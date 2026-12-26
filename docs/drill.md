# Swap drill: withdrawing ML-KEM-768

Experimental. Not audited. Not for production use. `make drill` writes this page from [results/drill.json](results/drill.json), which holds every connection.

Measured 2026-12-26 on linux/amd64: go1.27.3, Node v24.24.0 with OpenSSL 3.5.10. Each pairing ran 5 times in each stage.

`openssl` is OpenSSL reached through Node's `tls` module. It is not nginx.

Counts are client and server pairings: 2 client stacks times 2 server stacks. *Silently classical* was hybrid before the change and now connects without ML-KEM. *Withdrawn group used* counts pairings that connected with a group the new policy forbids.

## Summary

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

## Drill: permissive

- old: `baseline`, groups X25519MLKEM768, X25519; require_hybrid false
- new: `mlkem768-withdrawn`, groups SecP384r1MLKEM1024, X25519; require_hybrid false

| stage | go client, go server | go client, openssl server | openssl client, go server | openssl client, openssl server |
|---|---|---|---|---|
| before | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 |
| servers-first | classical-fallback X25519 | classical-fallback X25519 | classical-fallback X25519 | classical-fallback X25519 |
| clients-first | classical-fallback X25519 | classical-fallback X25519 | classical-fallback X25519 | classical-fallback X25519 |
| after | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |

Stages with a broken pairing: none. With a silently classical one: servers-first, clients-first. With an unstable one: none. Using a group the new policy forbids: before.

Forbidden-group check after the last stage: passed.

## Drill: strict

- old: `strict-baseline`, groups X25519MLKEM768; require_hybrid true
- new: `strict-mlkem768-withdrawn`, groups SecP384r1MLKEM1024; require_hybrid true

| stage | go client, go server | go client, openssl server | openssl client, go server | openssl client, openssl server |
|---|---|---|---|---|
| before | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 |
| servers-first | failed handshake_failure | failed handshake_failure | failed handshake_failure | failed handshake_failure |
| clients-first | failed handshake_failure | failed handshake_failure | failed handshake_failure | failed handshake_failure |
| after | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |

Stages with a broken pairing: servers-first, clients-first. With a silently classical one: none. With an unstable one: none. Using a group the new policy forbids: before.

Forbidden-group check after the last stage: passed.

## Drill: permissive with overlap

- old: `baseline`, groups X25519MLKEM768, X25519; require_hybrid false
- overlap: `overlap`, groups SecP384r1MLKEM1024, X25519MLKEM768, X25519; require_hybrid false
- new: `mlkem768-withdrawn`, groups SecP384r1MLKEM1024, X25519; require_hybrid false

| stage | go client, go server | go client, openssl server | openssl client, go server | openssl client, openssl server |
|---|---|---|---|---|
| before | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 |
| overlap-servers-first | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 |
| overlap-clients-first | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 |
| overlap | hybrid X25519MLKEM768 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |
| new-servers-first | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |
| new-clients-first | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |
| after | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |

Stages with a broken pairing: none. With a silently classical one: none. With an unstable one: none. Using a group the new policy forbids: before, overlap-servers-first, overlap-clients-first, overlap.

Forbidden-group check after the last stage: passed.

## Drill: strict with overlap

- old: `strict-baseline`, groups X25519MLKEM768; require_hybrid true
- overlap: `strict-overlap`, groups SecP384r1MLKEM1024, X25519MLKEM768; require_hybrid true
- new: `strict-mlkem768-withdrawn`, groups SecP384r1MLKEM1024; require_hybrid true

| stage | go client, go server | go client, openssl server | openssl client, go server | openssl client, openssl server |
|---|---|---|---|---|
| before | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 |
| overlap-servers-first | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 |
| overlap-clients-first | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 |
| overlap | hybrid X25519MLKEM768 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |
| new-servers-first | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |
| new-clients-first | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |
| after | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |

Stages with a broken pairing: none. With a silently classical one: none. With an unstable one: none. Using a group the new policy forbids: before, overlap-servers-first, overlap-clients-first, overlap.

Forbidden-group check after the last stage: passed.

## Handshake size

TCP payload bytes of one handshake in the strict drill, medians: client to server, then server to client. The test certificate chain is one small ECDSA P-256 certificate.

| client | server | before | bytes | after | bytes |
|---|---|---|---:|---|---:|
| go | go | X25519MLKEM768 | 1483 / 1802 | SecP384r1MLKEM1024 | 1932 / 2347 |
| go | openssl | X25519MLKEM768 | 1499 / 1818 | SecP384r1MLKEM1024 | 1948 / 2363 |
| openssl | go | X25519MLKEM768 | 1457 / 1802 | SecP384r1MLKEM1024 | 1906 / 2347 |
| openssl | openssl | X25519MLKEM768 | 1473 / 1818 | SecP384r1MLKEM1024 | 1922 / 2364 |

`openssl` is OpenSSL reached through Node's `tls` module. It is not nginx.
