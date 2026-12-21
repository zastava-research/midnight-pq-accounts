# Proof receipts

Each row is one invocation in execution order on the same Linux host. The address, message, keys and use counter are part of the experimental design, so only the two cached rotations form a repeated workload. Each trial has fresh test parameters and keys. The assigned, lookup and unusable row counts come from separate [cost-model runs](matrix.py) on the recorded IR, with polarity enabled for the inbox. The [public opening](alternative/results/account.log) has its own layout log. Proving logs supply timings and sizes.

The Linux host reports an AMD EPYC Genoa processor. Runs used three Rayon threads, one Tokio worker, a 375% CPU quota and a 10,500 MiB service memory limit. See [the first environment](receipts/primary/environment.txt) and [the runner settings](REPRODUCE.md). Parameter time measures local `unsafe_setup`. A deployment loading an existing SRS would have a different cost.

[CSV](logs/proofs.csv) · [Layouts](logs/matrix.csv) · [Verify](REPRODUCE.md)

| Trial | k | Assigned | Table | Test parameters, s | VK, s | PK, s | Prove, s | Process wall, s | Peak RSS, GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| [Device activation](receipts/activation/) | 20 | 947,268 | 852,227 | 52.36 | 26.89 | 4.76 | 178.62 | 262.72 | 4.14 |
| [Rotation 1](receipts/primary/) | 21 | 2,094,260 | 1,769,731 | 102.13 | 57.75 | 12.91 | 371.32 | 546.86 | 9.24 |
| [Apple fixture](receipts/apple/) | 21 | 2,053,594 | 1,114,371 | 105.01 | 51.61 | 11.70 | 266.09 | 437.44 | 7.66 |
| [Rotation 2](receipts/second/) | 21 | 2,094,260 | 1,769,731 | 103.43 | 58.53 | 13.46 | 361.65 | 539.93 | 9.21 |
| [Inbox append](receipts/inbox/) | 21 | 1,989,270 | 1,769,731 | 102.19 | 57.89 | 12.99 | 358.88 | 534.74 | 9.26 |
| [Public opening](receipts/exposed/) | 21 | 2,086,718 | 1,769,731 | 102.65 | 59.27 | 13.66 | 367.62 | 546.16 | 9.24 |

| Trial | PK, bytes | VK, bytes | Proof, bytes | Public instance, bytes | Verify Linux, ms | Verify Mac, ms |
|---|---:|---:|---:|---:|---:|---:|
| [Device activation](receipts/activation/) | 1,442,883,476 | 2,093 | 5,392 | 6,560 | 5.10 | 5.49 |
| [Rotation 1](receipts/primary/) | 2,944,217,569 | 2,093 | 5,392 | 9,664 | 9.95 | 27.05 |
| [Apple fixture](receipts/apple/) | 1,870,756,556 | 1,325 | 3,824 | 1,376 | 6.76 | 7.84 |
| [Rotation 2](receipts/second/) | 2,944,217,569 | 2,093 | 5,392 | 9,664 | 6.11 | 16.62 |
| [Inbox append](receipts/inbox/) | 2,944,218,001 | 2,093 | 5,392 | 10,304 | 6.25 | 19.74 |
| [Public opening](receipts/exposed/) | 2,944,279,605 | 2,093 | 5,392 | 64,768 | 13.13 | 20.59 |

## Interpretation

* Cached rotation, two successive messages and two separate VK/parameter sets. Median 366.48 s, range 361.65–371.32 s, sample standard deviation 6.83 s. Two observations cannot establish steady-state performance. There is no k22 timing control.
* Device activation includes the durable opening and its cached digest. The Apple fixture uses the standalone verifier with a pre-existing certified state. It signs a different message with a different key. The inbox call uses the Boolean patch. It has a different relation from rotation.
* The public opening trial uses a different software device. It reads all 842 fields of expanded key data from a local ledger transcript. This changes disclosure and the public input size. Only the rotation was proved in this variant.
* The lab called the unmodified Rust verifier in a new process for each detached proof. It rejected three modified instances per proof, incrementing the first, second and last field separately. Linux and Mac times are single calls and can vary with startup and scheduling. The public bytes were also reconstructed from the signed fixtures using the same instance-generation code in a separate process. See [the state-only ledger simulation](ledger/README.md).
* All layouts reserve seven rows. Times are wall-clock seconds unless marked ms. RSS uses decimal GB from GNU time KiB. It covers the whole prover process including parameter and key generation. PK length counts serialized bytes. It is not the peak allocation. Proof time excludes the initial preimage check, compilation and separate verification.
* Each trial used one experimental low-memory key generation for one proof. Key equality with an unmodified k=21 key generator remains untested. Test parameters and proof bindings are unsuitable for submission.

Rebuild with `python3 -IB results.py | cmp - RESULTS.md` after running `python3 -IB audit.py`.
