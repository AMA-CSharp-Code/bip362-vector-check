"""Which vectors depend on which reading? Each ablation changes one rule and lists the vectors
whose result changes. Run: python ablate.py"""
import importlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
D = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "spec", "test_vectors.json"),
                   encoding="utf-8"))


def fresh():
    for m in [m for m in sys.modules if m.startswith("bip362check")]:
        del sys.modules[m]
    import bip362check.classify as c
    import bip362check.crypto as cr
    import bip362check.extract as e
    import bip362check.script as s
    return c, cr, e, s


def failures(c, e):
    bad = []
    for sec in ("script_vectors", "history_vectors", "classification_vectors"):
        for v in D[sec]:
            if c.assign_level(bytes.fromhex(v["script_pubkey"]), c.Evidence.from_json(v["evidence"])) != v["expected"]:
                bad.append(v["id"])
    for v in D["extraction_vectors"]:
        want = c.Evidence.from_json(v["expected_evidence"])
        try:
            got = e.extract(e.parse_tx(bytes.fromhex(v["tx"])),
                            [bytes.fromhex(p) if p else b"" for p in v["prevout_scripts"]], v["bip360_active"])
        except e.ParseError:
            bad.append(v["id"])
            continue
        norm = lambda ev: (sorted(k.hex() for k in ev.published_keys), [x.hex() for x in ev.revealed_scripts],
                           [(l.version, l.script.hex(), [h.hex() for h in l.path]) for l in ev.revealed_leaves])
        ok = norm(got) == norm(want)
        got.complete = bool(v.get("classification_complete", False))
        for cl in v["classifications"]:
            ok = ok and c.assign_level(bytes.fromhex(cl["script_pubkey"]), got) == cl["expected"]
        if not ok:
            bad.append(v["id"])
    return bad


def run(name, patch):
    c, cr, e, s = fresh()
    patch(c, cr, e, s)
    print(f"{name}\n    changes: {failures(c, e) or 'none'}")


def a_baseline(c, cr, e, s):
    pass


def a_r1_rescan_nested(c, cr, e, s):
    orig = e._script_pushes

    def deep(script, depth=0):
        out = []
        for p in orig(script):
            out.append(p)
            if depth < 3 and len(p) > 1:
                out += deep(p, depth + 1)
        return out
    e._script_pushes = deep


def a_r2_script_itself_not_a_key(c, cr, e, s):
    orig = e.keys_in_revealed

    def f(ev):
        return [k for k in orig(ev) if k not in ev.revealed_scripts]
    e.keys_in_revealed = f
    orig_extract = e.extract

    def g(tx, prev, act):
        ev = orig_extract(tx, prev, act)
        return ev
    e.extract = g
    # in extraction, the revealed script arrives as a witness item, so also drop witness-item keys
    # that equal a revealed script
    def sec_items(self, items):
        for it in items:
            self.add_x(cr.sec_key_x(it))
    e._Keys.sec_items = sec_items


def a_r2_no_keys_from_revealed_in_classifier(c, cr, e, s):
    e.keys_in_revealed = lambda ev: []


def a_r3_xonly_everywhere(c, cr, e, s):
    e._Keys.sec_items = lambda self, items: [self.add_x(cr.key_x(it)) for it in items]


def a_r3_xonly_never_in_stack(c, cr, e, s):
    orig = e._Keys.any_items
    state = {"n": 0}

    def any_items(self, items):
        state["n"] += 1
        # extract() calls any_items twice per revealed leaf: leaf pushes, then stack items
        if state["n"] % 2 == 0:
            return e._Keys.sec_items(self, items)
        return orig(self, items)
    e._Keys.any_items = any_items


def a_r3_xonly_not_in_leaf_pushes(c, cr, e, s):
    orig = e._Keys.any_items
    state = {"n": 0}

    def any_items(self, items):
        state["n"] += 1
        if state["n"] % 2 == 1:
            return e._Keys.sec_items(self, items)
        return orig(self, items)
    e._Keys.any_items = any_items


def a_r3_no_internal_key(c, cr, e, s):
    orig = e._reveal_leaf

    def f(w, kind):
        rv = orig(w, kind)
        if rv and kind == "P2TR":
            leaf, cb, stack = rv
            return leaf, cb[:1] + b"\x00" * 32 + cb[33:], stack
        return rv
    e._reveal_leaf = f


def a_r4_truncated_script_gives_nothing(c, cr, e, s):
    def pushes(script):
        ops, complete = s.decode(script)
        return [o.data for o in ops if o.data is not None] if complete else []
    e._script_pushes = pushes


def a_p2pk_any_push_encoding(c, cr, e, s):
    orig = s.classify_type

    def f(spk):
        t = orig(spk)
        if t.kind == "NONSTANDARD":
            ops, ok = s.decode(spk)
            if ok and len(ops) == 2 and ops[0].data is not None and len(ops[0].data) in (33, 65) \
                    and ops[1].opcode == s.OP_CHECKSIG:
                return s.OutputType("P2PK", pushes=(ops[0].data,))
        return t
    s.classify_type = f
    c.classify_type = f


def a_hybrid_parity_not_checked(c, cr, e, s):
    orig = cr.key_x

    def f(data):
        if len(data) == 65 and data[0] in (6, 7):
            return orig(b"\x04" + data[1:])
        return orig(data)
    cr.key_x = f
    cr.sec_key_x = lambda data: f(data) if len(data) in (33, 65) else None


def a_xonly_even_y_only(c, cr, e, s):
    orig = cr.six_encodings
    cr.six_encodings = lambda x: orig(x)[:3]


def a_annex_needs_three_items_for_p2mr(c, cr, e, s):
    orig = e._reveal_leaf

    def f(w, kind):
        if kind == "P2MR" and len(w) == 2 and w[-1][:1] == b"\x50":
            cb = w[-1]
            if (len(cb) - 1) % 32 or (len(cb) - 1) // 32 > 128 or not cb[0] & 1:
                return None
            return c.Leaf(cb[0] & 0xFE, w[-2], [cb[1:][i:i + 32] for i in range(0, len(cb) - 1, 32)]), cb, []
        return orig(w, kind)
    e._reveal_leaf = f


if __name__ == "__main__":
    for fn in [a_baseline, a_r1_rescan_nested, a_r2_no_keys_from_revealed_in_classifier,
               a_r3_xonly_everywhere, a_r3_xonly_never_in_stack, a_r3_xonly_not_in_leaf_pushes,
               a_r3_no_internal_key, a_r4_truncated_script_gives_nothing, a_p2pk_any_push_encoding,
               a_hybrid_parity_not_checked, a_xonly_even_y_only, a_annex_needs_three_items_for_p2mr]:
        run(fn.__name__[2:], fn)


# ---- second batch (added in the audit) ----
def b_r4_truncated_script_gives_nothing_everywhere(c, cr, e, s):
    orig = s.decode

    def dec(script):
        ops, ok = orig(script)
        return (ops if ok else []), ok
    e.decode = dec


SUCCESS = {80, 98} | set(range(126, 130)) | set(range(131, 135)) | {137, 138, 141, 142} | set(range(149, 154)) | set(range(187, 255))


def b_r4_op_success_stops_leaf_decoding(c, cr, e, s):
    orig_any = e._Keys.any_items
    orig_pushes = e._script_pushes

    def pushes(script):
        ops, _ = s.decode(script)
        out = []
        for o in ops:
            if o.data is None and o.opcode in SUCCESS:
                break
            if o.data is not None:
                out.append(o.data)
        return out
    e._script_pushes = pushes


def b_r4_unknown_leaf_version_publishes_nothing(c, cr, e, s):
    orig = e._reveal_leaf

    def f(w, kind):
        rv = orig(w, kind)
        if rv and rv[0].version != 0xC0:
            leaf, cb, stack = rv
            return c.Leaf(leaf.version, b"", leaf.path), cb, []
        return rv
    # only the key harvest should change, not the revealed leaf, so patch the harvest instead
    orig_extract = e.extract

    def g(tx, prev, act):
        ev = orig_extract(tx, prev, act)
        return ev
    orig_any = e._Keys.any_items
    state = {"skip": False}
    orig_reveal = e._reveal_leaf

    def reveal(w, kind):
        rv = orig_reveal(w, kind)
        state["skip"] = bool(rv and rv[0].version != 0xC0)
        return rv
    e._reveal_leaf = reveal
    e._Keys.any_items = lambda self, items: None if state["skip"] else orig_any(self, items)


def b_r2_revealed_script_itself_is_not_an_item(c, cr, e, s):
    orig_k = e.keys_in_revealed
    e.keys_in_revealed = lambda ev: [k for k in orig_k(ev) if k not in ev.revealed_scripts]
    orig_extract = e.extract

    def g(tx, prev, act):
        ev = orig_extract(tx, prev, act)
        drop = {cr.key_x(sc) for sc in ev.revealed_scripts if cr.sec_key_x(sc) is not None}
        ev.published_keys = [k for k in ev.published_keys if int.from_bytes(k, "big") not in drop]
        return ev
    e.extract = g


def b_p2sh_first_match_instead_of_last(c, cr, e, s):
    orig = s.pushed_items
    e.pushed_items = lambda ops: list(reversed(orig(ops)))


def b_p2sh_data_pushes_only(c, cr, e, s):
    e.pushed_items = lambda ops: [o.data for o in ops if o.data is not None]


if __name__ == "__main__":
    print("---- second batch ----")
    for fn in [b_r4_truncated_script_gives_nothing_everywhere, b_r4_op_success_stops_leaf_decoding,
               b_r4_unknown_leaf_version_publishes_nothing, b_r2_revealed_script_itself_is_not_an_item,
               b_p2sh_first_match_instead_of_last, b_p2sh_data_pushes_only]:
        run(fn.__name__[2:], fn)
