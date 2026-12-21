"""Fold static Bool complements into logic gates in an isolated v3.2.0 build.

Run on the per-experiment host directory after the other source patches.
The program IR, evaluator, witness and instance format do not change.
"""
from pathlib import Path
import sys


def rewrite(text):
    before, marker, body = text.partition("impl Relation for IrSource {")
    if not marker:
        raise ValueError("unexpected backend")

    def change(old, new, n=1):
        nonlocal body
        if body.count(old) != n:
            raise ValueError(f"{body.count(old)} occurrences of {old!r}, expected {n}")
        body = body.replace(old, new)

    # Store a static interpretation bit only for Bool. Ordinary consumers see
    # a real cell with the logical value, including all public outputs.
    change("HashMap<Identifier, CircuitValue>", "SynthMemory", 5)
    change("        let mut memory: SynthMemory", """        // (v, true) stands for the complement of the assigned Boolean v.
        // This polarity is known from the instruction stream before proving.
        type SynthMemory = HashMap<Identifier, (CircuitValue, bool)>;
        let mut memory: SynthMemory""")
    for key, rhs, n in (
        ("id.name", "assigned", 1), ("output", "x", 2),
        ("output", "CircuitValue::Bytes(bytes)", 1),
        ("outputs.0", "low", 1), ("outputs.1", "high", 1),
        ("output", "CircuitValue::Bytes(out_bytes.to_vec())", 1),
    ):
        change(f'memory.insert({key}.clone(), {rhs});',
               f'memory.insert({key}.clone(), ({rhs}, false));', n)

    change(") -> Result<&'a CircuitValue, Error> {",
           ") -> Result<&'a (CircuitValue, bool), Error> {")
    change("                Operand::Variable(id) => idx(memory, id).cloned(),", """                Operand::Variable(id) => {
                    let (v, flip) = idx(memory, id)?;
                    if *flip {
                        let bit = AssignedBit::try_from(v.clone())?;
                        std.not(layouter, &bit).map(CircuitValue::Bool)
                    } else {
                        Ok(v.clone())
                    }
                }""")

    start = body.index("        fn resolve_bit_list(")
    end = body.index("            // If id exists in the witness memory", start)
    body = body[:start] + """        // Boolean operations can consume the polarity directly.
        fn signed_bit(
            memory: &SynthMemory,
            op: &Operand,
        ) -> Result<(AssignedBit<outer::Scalar>, bool), Error> {
            // Immediates resolve to Native, which the original Bool gates reject.
            let Operand::Variable(id) = op else {
                return Err(Error::Synthesis("Expected Boolean operand".into()));
            };
            let (cell, flip) = idx(memory, id)?;
            Ok((AssignedBit::try_from(cell.clone())?, *flip))
        }

        let insert_signed = |id: Identifier, cell: CircuitValue, flip: bool, mem: &mut SynthMemory|
         -> Result<(), Error> {
""" + body[end:]
    change("                .zip(cell.value())\n                .error_if_known_and(|(preproc, v)| {\n                    if let Some(expected)",
           """                .zip(cell.value().map(|v| match (v, flip) {
                    (IrValue::Bool(b), true) => IrValue::Bool(!b),
                    (v, false) => v,
                    _ => unreachable!("polarity only applies to Bool"),
                }))
                .error_if_known_and(|(preproc, v)| {
                    if let Some(expected)""")
    change("            mem.insert(id, cell);\n            Ok(())\n        };",
           """            mem.insert(id, (cell, flip));
            Ok(())
        };

        let mem_insert = |id, cell, mem: &mut SynthMemory| insert_signed(id, cell, false, mem);""")
    change("""                I::Neg { a, output } => {
                    let a_val = resolve_operand(std, layouter, &memory, a)?;""",
           """                I::Neg { a, output } => {
                    if let Operand::Variable(id) = a {
                        if let (CircuitValue::Bool(bit), flip) = idx(&memory, id)? {
                            let cell = CircuitValue::Bool(bit.clone());
                            insert_signed(output.clone(), cell, !*flip, &mut memory)?;
                            continue;
                        }
                    }
                    let a_val = resolve_operand(std, layouter, &memory, a)?;""")
    start = body.index("                I::And { inputs, output } => {")
    end = body.index("                I::LessThan", start)
    body = body[:start] + """                I::And { inputs, output } | I::Or { inputs, output } => {
                    let is_or = matches!(ins, I::Or { .. });
                    let (first, rest) = inputs.split_first()
                        .ok_or_else(|| Error::Synthesis("Empty Boolean gate".into()))?;
                    let (mut a, mut flip_a) = signed_bit(&memory, first)?;
                    for op in rest {
                        let (b, flip_b) = signed_bit(&memory, op)?;
                        if flip_a == flip_b {
                            // De Morgan when both are complemented.
                            a = if is_or ^ flip_a {
                                std.or(layouter, &[a, b])?
                            } else {
                                std.and(layouter, &[a, b])?
                            };
                        } else {
                            // (!x & y) = x ? 0 : y.  (!x | y) = x ? y : 1.
                            let (x, y) = if flip_a { (a, b) } else { (b, a) };
                            let c: AssignedBit<outer::Scalar> = std.assign_fixed(layouter, is_or)?;
                            a = if is_or {
                                std.select(layouter, &x, &y, &c)?
                            } else {
                                std.select(layouter, &x, &c, &y)?
                            };
                            flip_a = false;
                        }
                    }
                    insert_signed(output.clone(), CircuitValue::Bool(a), flip_a, &mut memory)?;
                }
                I::Xor { inputs, output } => {
                    if inputs.is_empty() {
                        return Err(Error::Synthesis("Empty Boolean gate".into()));
                    }
                    let mut bits = Vec::with_capacity(inputs.len());
                    let mut flip = false;
                    for op in inputs {
                        let (bit, f) = signed_bit(&memory, op)?;
                        bits.push(bit);
                        flip ^= f;
                    }
                    let result = CircuitValue::Bool(std.xor(layouter, &bits)?);
                    insert_signed(output.clone(), result, flip, &mut memory)?;
                }
""" + body[end:]
    # Communications commitment reads original inputs. Honor polarity on this
    # direct access too, even though SSA excludes redefinitions.
    change("""                if let Some(val) = memory.get(&id.name) {
                    for cv in encode_incircuit(std, layouter, val)? {""", """                if memory.contains_key(&id.name) {
                    let op = Operand::Variable(id.name.clone());
                    let val = resolve_operand(std, layouter, &memory, &op)?;
                    for cv in encode_incircuit(std, layouter, &val)? {""")
    return before + marker + body


if __name__ == "__main__":
    path = Path(sys.argv[1]) / "midnight-zkir-3.2.0/src/ir_vm.rs"
    if path.is_symlink() or ".cargo" in path.resolve().parts:
        sys.exit("Apply only to an isolated copy")
    path.write_text(rewrite(path.read_text()))
