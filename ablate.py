"""Which vectors depend on which reading?

Each ablation changes one rule of the checker and lists the vectors whose result changes from the
baseline. A vector is cited for a rule in README.md only if it appears here for that rule.
Run: python ablate.py
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
D = json.load(open(os.path.join(HERE, "spec", "test_vectors.json"), encoding="utf-8"))
# BIP 342 OP_SUCCESSx opcodes.
OP_SUCCESS = ({80, 98} | set(range(126, 130)) | set(range(131, 135)) | {137, 138, 141, 142}
              | set(range(149, 154)) | set(range(187, 255)))


def fresh():
    """Reload the checker so that one ablation's patches do not leak into the next."""
    for m in [m for m in sys.modules if m.startswith("bip362check")]:
        del sys.modules[m]
    import bip362check.classify as c
    import bip362check.crypto as cr
    import bip362check.extract as e
    import bip362check.script as s
    return c, cr, e, s


def _norm(ev):
    return (sorted(k.hex() for k in ev.published_keys), [x.hex() for x in ev.revealed_scripts],
            [(l.version, l.script.hex(), [h.hex() for h in l.path]) for l in ev.revealed_leaves])


def disagreeing(c, e):
    bad = []
    for sec in ("script_vectors", "history_vectors", "classification_vectors"):
        for v in D[sec]:
            if c.assign_level(bytes.fromhex(v["script_pubkey"]), c.Evidence.from_json(v["evidence"])) != v["expected"]:
                bad.append(v["id"])
    for v in D["extraction_vectors"]:
        try:
            got = e.extract(e.parse_tx(bytes.fromhex(v["tx"])),
                            [bytes.fromhex(p) if p else b"" for p in v["prevout_scripts"]], v["bip360_active"])
        except e.ParseError:
            bad.append(v["id"])
            continue
        ok = _norm(got) == _norm(c.Evidence.from_json(v["expected_evidence"]))
        got.complete = bool(v.get("classification_complete", False))
        ok = ok and all(c.assign_level(bytes.fromhex(x["script_pubkey"]), got) == x["expected"]
                        for x in v["classifications"])
        if not ok:
            bad.append(v["id"])
    return bad


# ---- one function per changed rule; each receives the freshly loaded modules ----
def r1_rescan_bytes_nested_in_pushes(c, cr, e, s):
    orig = e._script_pushes

    def deep(script, depth=0):
        out = []
        for p in orig(script):
            out.append(p)
            if depth < 3 and len(p) > 1:
                out += deep(p, depth + 1)
        return out
    e._script_pushes = deep


def r2_revealed_script_that_is_a_key_does_not_count(c, cr, e, s):
    orig_keys, orig_extract = e.keys_in_revealed, e.extract
    e.keys_in_revealed = lambda ev: [k for k in orig_keys(ev) if k not in ev.revealed_scripts]

    def extract(tx, prev, active):
        ev = orig_extract(tx, prev, active)
        drop = {cr.key_x(sc) for sc in ev.revealed_scripts if cr.sec_key_x(sc) is not None}
        ev.published_keys = [k for k in ev.published_keys if int.from_bytes(k, "big") not in drop]
        return ev
    e.extract = extract


def r3_xonly_counts_in_every_item(c, cr, e, s):
    e._Keys.sec_items = lambda self, items: [self.add_x(cr.key_x(it)) for it in items]


def r3_xonly_not_in_script_path_stack_items(c, cr, e, s):
    e._Keys.stack_items = e._Keys.sec_items


def r3_xonly_not_in_leaf_pushes(c, cr, e, s):
    e._Keys.leaf_pushes = e._Keys.sec_items


def r3_internal_key_not_published(c, cr, e, s):
    e._Keys.internal_key = lambda self, cb: None


def r4_truncated_script_publishes_nothing(c, cr, e, s):
    orig = s.decode

    def decode(script):
        ops, complete = orig(script)
        return (ops if complete else []), complete
    e.decode = decode


def r4_op_success_stops_decoding(c, cr, e, s):
    def pushes(script):
        out = []
        for o in s.decode(script)[0]:
            if o.data is None and o.opcode in OP_SUCCESS:
                break
            if o.data is not None:
                out.append(o.data)
        return out
    e._script_pushes = pushes


def r4_unknown_leaf_version_publishes_nothing(c, cr, e, s):
    orig_reveal = e._reveal_leaf
    orig_leaf, orig_stack = e._Keys.leaf_pushes, e._Keys.stack_items
    unknown = {"now": False}

    def reveal(witness, kind):
        rv = orig_reveal(witness, kind)
        unknown["now"] = bool(rv and rv[0].version != 0xC0)
        return rv
    e._reveal_leaf = reveal
    e._Keys.leaf_pushes = lambda self, items: None if unknown["now"] else orig_leaf(self, items)
    e._Keys.stack_items = lambda self, items: None if unknown["now"] else orig_stack(self, items)


def r5_classifier_ignores_keys_in_revealed_scripts(c, cr, e, s):
    e.keys_in_revealed = lambda ev: []


def template_p2pk_any_push_encoding(c, cr, e, s):
    orig = s.classify_type

    def classify_type(spk):
        t = orig(spk)
        if t.kind == "NONSTANDARD":
            ops, complete = s.decode(spk)
            if (complete and len(ops) == 2 and ops[0].data is not None and len(ops[0].data) in (33, 65)
                    and ops[1].opcode == s.OP_CHECKSIG):
                return s.OutputType("P2PK", pushes=(ops[0].data,))
        return t
    c.classify_type = classify_type


def hybrid_key_parity_not_checked(c, cr, e, s):
    orig = cr.key_x

    def key_x(data):
        if len(data) == 65 and data[0] in (6, 7):
            return orig(b"\x04" + data[1:])
        return orig(data)
    cr.key_x = key_x
    cr.sec_key_x = lambda data: key_x(data) if len(data) in (33, 65) else None


def xonly_key_matches_even_y_point_only(c, cr, e, s):
    orig = cr.six_encodings
    cr.six_encodings = lambda x: orig(x)[:3]


def p2sh_items_are_data_pushes_only(c, cr, e, s):
    e.pushed_items = lambda ops: [o.data for o in ops if o.data is not None]


def p2mr_annex_needs_three_items_as_in_bip360(c, cr, e, s):
    orig = e._reveal_leaf

    def reveal(witness, kind):
        if kind == "P2MR" and len(witness) == 2 and witness[-1][:1] == b"\x50":
            cb = witness[-1]  # BIP 360: with two items there is no annex; this is the control block
            if (len(cb) - 1) % 32 or (len(cb) - 1) // 32 > 128 or not cb[0] & 1:
                return None
            path = [cb[1:][i:i + 32] for i in range(0, len(cb) - 1, 32)]
            return c.Leaf(cb[0] & 0xFE, witness[-2], path), cb, []
        return orig(witness, kind)
    e._reveal_leaf = reveal


ABLATIONS = [
    r1_rescan_bytes_nested_in_pushes, r2_revealed_script_that_is_a_key_does_not_count,
    r3_xonly_counts_in_every_item, r3_xonly_not_in_script_path_stack_items, r3_xonly_not_in_leaf_pushes,
    r3_internal_key_not_published, r4_truncated_script_publishes_nothing, r4_op_success_stops_decoding,
    r4_unknown_leaf_version_publishes_nothing, r5_classifier_ignores_keys_in_revealed_scripts,
    template_p2pk_any_push_encoding, hybrid_key_parity_not_checked, xonly_key_matches_even_y_point_only,
    p2sh_items_are_data_pushes_only, p2mr_annex_needs_three_items_as_in_bip360,
]


def main():
    c, cr, e, s = fresh()
    base = set(disagreeing(c, e))
    print(f"baseline disagrees on: {sorted(base) or 'nothing'}")
    for ablation in ABLATIONS:
        c, cr, e, s = fresh()
        ablation(c, cr, e, s)
        now = set(disagreeing(c, e))
        gained = [v for v in disagreeing(c, e) if v not in base]
        fixed = sorted(base - now)
        line = f"{ablation.__name__}: newly disagree {gained or 'none'}"
        if fixed:
            line += f"; now agree {fixed}"
        print(line)


if __name__ == "__main__":
    main()
