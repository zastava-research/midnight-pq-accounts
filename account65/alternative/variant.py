"""Generate a fresh, one-device public-key Account control, keeping the operation challenge fixed."""
from pathlib import Path
import sys
import shutil

assert __debug__
source = Path(__file__).resolve().parents[1] / 'account'
dest = Path(sys.argv[1])
dest.mkdir(exist_ok=False)
for f in ('challenge.mjs', 'compile.sh', 'negative.mjs'):
    shutil.copyfile(source / f, dest / f)


def replace(s, old, new):
    assert s.count(old) == 1, old
    return s.replace(old, new)


arm = (source / 'arm.compact').read_text()
arm = replace(arm, '// The initial activation proves a durable and cached opening in one statement.',
'''// One public ledger entry, valid only for the initial device at epoch zero.
export ledger publicOpening: Vector<842, Field>;
export ledger registration: Vector<3, Field>;''')
arm = replace(arm, 'id: Vector<2, Field>', 'id: Vector<3, Field>')
arm = replace(arm, 'Bytes<32>, Bytes<32>, Vector<2, Field>', 'Bytes<32>, Bytes<32>, Vector<3, Field>')
arm = replace(arm, '"passport:boot:mldsa65:v1"', '"passport:boot:ml65:public:v1"')
arm = replace(arm, 'opening: Vector<842, Field>, salt: Bytes<32>',
              'opening: Vector<842, Field>, salt: Bytes<32>, label: Field')
arm = replace(arm, 'salt, [lo, hi]', 'salt, [lo, hi, label]')
start = arm.index('  const digest = transientHash')
end = arm.index('  do_activate_initial_device(', start)
arm = arm[:start] + '''  publicOpening = disclose(opening);
  registration = disclose([lo, hi, label]);
''' + arm[end:]
arm = replace(arm, '[lo, hi, digest]', '[lo, hi, label]')
arm = replace(arm, '  // The verifier inserted into ZKIR constrains these witness slots.', '''  assert(device_id == 0, "initial device only");
  assert(device_epoch == 0, "initial epoch only");
  assert(registration == disclose(credential), "wrong public registration");
  assert(publicOpening[0] != (0 as Field), "uninitialized public key");
  // The verifier inserted into ZKIR reads the entire publicOpening transcript.''')
assert 'transientHash' not in arm
(dest / 'arm.compact').write_text(arm)

js = (source / 'gen.mjs').read_text()
js = replace(js, 'credential.slice(0,2).map(BigInt)', 'credential.map(BigInt)')
js = replace(js, '[opening.map(BigInt),salt(label)]',
             '[opening.map(BigInt),salt(label),BigInt(credential[2])]')
js = replace(js, '[wrong,salt(label)]', '[wrong,salt(label),BigInt(credential[2])]')
js = replace(js, '  let current = active.s;', '''  assert.deepEqual(state(active.s).publicOpening,opening.map(BigInt));
  assert.deepEqual(state(active.s).registration,credential.map(BigInt));
  await reject(label, 'wrong label at activation',
    ()=>call(init,account,activation,[opening.map(BigInt),salt(label),BigInt(credential[2]) ^ 1n]),
    /boot commitment mismatch/);
  let current = active.s;''')
js = replace(js, '    const advice = input.advice ?? input.hints;', '''    assert.equal(input.advice.length,47822);
    assert.deepEqual(input.advice.slice(0,842),opening);
    const advice = input.advice.slice(842);''')
js = replace(js, '    const after = state(actual.s);', '''    const after = state(actual.s);
    assert.deepEqual(after.publicOpening,opening.map(BigInt));
    assert.deepEqual(after.registration,credential.map(BigInt));''')
(dest / 'gen.mjs').write_text(js)

# Expanded data is read from the ledger transcript. Flipping private hint
# fields in the baseline controls would now change different computations.
neg = (source / 'negative.mjs').read_text()
neg = neg[neg.index("import assert"):]
neg = ("// This variant deliberately edits the public transcript for opening tests,\n"
       "// and uses a successor transcript for the stale-signature test.\n" + neg)
i, j = neg.index("    'bad-opening':"), neg.index("    'bad-message':")
neg = neg[:i] + """    'bad-opening': t => { opening(t)[1][0] ^= 1; },
    'other-opening': t => {
      const replacement = opening(other.t);
      const old = opening(t);
      for (let i=0; i<842; i++) old[i] = replacement[i];
    },
""" + neg[j:]
neg = replace(neg, '  const mutations = {', '''  const opening = t => {
    const op = t.publicTranscript.filter(x=>x.popeq?.result.value.length===842);
    assert.equal(op.length,1);
    return op[0].popeq.result.value;
  };
  const mutations = {''')
(dest / 'negative.mjs').write_text(neg)
