# In-memory ledger state test

[run.mjs](run.mjs) installs the two measured VK byte strings, deploys to an empty `undeployed` Ledger v9 instance, and obtains the deployment address. [Two separate software signatures](fixture/signed.json) authorize encryption-key changes for that address. The [state report](fixture/results.json) records the effects. The counter, nonce, viewing revision, round and device commitments are checked on each call.

This is a **proof-erased state simulation**. The preflight uses the compiled shell for WASM transcript offsets. A separate Rust VM checks the captured preimage against the full linked binary before the state update. The test stops at the proof provider and applies a proof-erased transaction to an in-memory ledger with contract proof checking and balancing off. It neither funds an account nor tests a ledger-bound proof. The data in [the standalone receipts](../receipts/) use synthetic addresses and test parameters. A real submission needs the deployment-specific signatures, proof binding, ledger parameters, funding and transaction validation.

Run from the study directory after `replay.sh`, with the same absolute paths.

```sh
mkdir "$W/account/ledger"
cp ledger/package*.json "$W/account/ledger/"
npm ci --ignore-scripts --no-audit --no-fund --prefix "$W/account/ledger"
node ledger/run.mjs replay "$W/account" "$B/lab" "$W" "$S/experiments/bytes65" "$PWD/ledger/fixture"
```

Record mode was used once with disposable software keys. Replay mode needs only the public fixture.

## Why these receipts cannot be submitted

On [the pinned v9 reference](https://github.com/midnightntwrk/midnight-ledger/blob/67f9f97246339539af0091c4d8c6bc5ab236a191/ledger/src/verify.rs#L1957-L1998), the first public field binds data including the address, entry point, call effects and the parent transaction. The preflight callback here received a nonzero binding for every ledger call. The archived proofs have zero at that position. The detached lab verifier rejects a change to that field. In addition, the [verifier parameters](https://github.com/midnightntwrk/midnight-ledger/blob/67f9f97246339539af0091c4d8c6bc5ab236a191/transient-crypto/src/proofs.rs#L121-L128) come from the ledger distribution, while this study samples its own setup for every trial. Installing the measured VK in a local test contract does not align those inputs. The next test requires a compatible SRS, deployed address, a signature for the deployed state and proof creation with the ledger-provided binding. Turning on a flag for a proof-erased transaction cannot establish that.
