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

## Drill: permissive

- old: `baseline`, groups X25519MLKEM768, X25519; require_hybrid false
- new: `mlkem768-withdrawn`, groups SecP384r1MLKEM1024, X25519; require_hybrid false

| stage | go client, go server | go client, openssl server | openssl client, go server | openssl client, openssl server |
|---|---|---|---|---|
| before | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 | hybrid X25519MLKEM768 |
| servers-first | classical-fallback X25519 | classical-fallback X25519 | classical-fallback X25519 | classical-fallback X25519 |
| clients-first | classical-fallback X25519 | classical-fallback X25519 | classical-fallback X25519 | classical-fallback X25519 |
| after | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 | hybrid SecP384r1MLKEM1024 |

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

Forbidden-group check after the last stage: passed.

`openssl` is OpenSSL reached through Node's `tls` module. It is not nginx.
