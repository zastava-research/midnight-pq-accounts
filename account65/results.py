"""Render the measurement page from the audited receipt table. Run after audit.py."""
import csv
from pathlib import Path
from statistics import median, stdev

root=Path(__file__).resolve().parent
labels=dict(activation="Device activation", primary="Rotation 1", apple="Apple fixture",
            second="Rotation 2", inbox="Inbox append", exposed="Public opening")
with (root/'logs/proofs.csv').open() as f:
    rows=list(csv.DictReader(f))

def time_s(r,k):
    return float(r[k+'_ms']) / 1000

def trial(r):
    ident=r['trial']
    return f"[{labels[ident]}](receipts/{ident}/)"

print("""# Proof receipts

Each row is one invocation in execution order on the same Linux host. The address, message, keys and use counter are part of the experimental design, so only the two cached rotations form a repeated workload. Each trial has fresh test parameters and keys. The assigned, lookup and unusable row counts come from separate [cost-model runs](matrix.py) on the recorded IR, with polarity enabled for the inbox. The [public opening](alternative/results/account.log) has its own layout log. Proving logs supply timings and sizes.

The Linux host reports an AMD EPYC Genoa processor. Runs used three Rayon threads, one Tokio worker, a 375% CPU quota and a 10,500 MiB service memory limit. See [the first environment](receipts/primary/environment.txt) and [the runner settings](REPRODUCE.md). Parameter time measures local `unsafe_setup`. A deployment loading an existing SRS would have a different cost.

[CSV](logs/proofs.csv) · [Layouts](logs/matrix.csv) · [Verify](REPRODUCE.md)

| Trial | k | Assigned | Table | Test parameters, s | VK, s | PK, s | Prove, s | Process wall, s | Peak RSS, GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|""")
order=[]
for r in rows:
    order.append((root/'receipts'/r['trial']/'environment.txt').read_text().splitlines()[0])
    assert r['unusable']=='7'
    fields=[trial(r),r['k'],f"{int(r['assigned']):,}",f"{int(r['lookup']):,}",
            *(f"{time_s(r,k):.2f}" for k in ('params','vk','pk','prove')),
            r['wall_s'],f"{int(r['rss_KiB'])*1024/1e9:.2f}"]
    print('| '+' | '.join(fields)+' |')
assert order==sorted(order)
print("""
| Trial | PK, bytes | VK, bytes | Proof, bytes | Public instance, bytes | Verify Linux, ms | Verify Mac, ms |
|---|---:|---:|---:|---:|---:|---:|""")
for r in rows:
    fields=[trial(r),*(f"{int(r[k+'_bytes']):,}" for k in ('pk','vk','proof','instance')),
            *(f"{float(r['verify_'+k+'_ms']):.2f}" for k in ('linux','mac'))]
    print('| '+' | '.join(fields)+' |')

rot=[r for r in rows if r['trial'] in ('primary','second')]
assert len(rot)==2
t=[time_s(r,'prove') for r in rot]
print(f"""
## Interpretation

* Cached rotation, two successive messages and two separate VK/parameter sets. Median {median(t):.2f} s, range {min(t):.2f}–{max(t):.2f} s, sample standard deviation {stdev(t):.2f} s. Two observations cannot establish steady-state performance. There is no k22 timing control.
* Device activation includes the durable opening and its cached digest. The Apple fixture uses the standalone verifier with a pre-existing certified state. It signs a different message with a different key. The inbox call uses the Boolean patch. It has a different relation from rotation.
* The public opening trial uses a different software device. It reads all 842 fields of expanded key data from a local ledger transcript. This changes disclosure and the public input size. Only the rotation was proved in this variant.
* The lab called the unmodified Rust verifier in a new process for each detached proof. It rejected three modified instances per proof, incrementing the first, second and last field separately. Linux and Mac times are single calls and can vary with startup and scheduling. The public bytes were also reconstructed from the signed fixtures using the same instance-generation code in a separate process. See [the state-only ledger simulation](ledger/README.md).
* All layouts reserve seven rows. Times are wall-clock seconds unless marked ms. RSS uses decimal GB from GNU time KiB. It covers the whole prover process including parameter and key generation. PK length counts serialized bytes. It is not the peak allocation. Proof time excludes the initial preimage check, compilation and separate verification.
* Each trial used one experimental low-memory key generation for one proof. Key equality with an unmodified k=21 key generator remains untested. Test parameters and proof bindings are unsuitable for submission.

Rebuild with `python3 -IB results.py | cmp - RESULTS.md` after running `python3 -IB audit.py`.
""".rstrip())
