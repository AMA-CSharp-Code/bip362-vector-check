"""Run the published BIP 362 vectors against this clean-room checker and print every mismatch."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bip362check.classify import Evidence, assign_level  # noqa: E402
from bip362check.extract import ParseError, extract, parse_tx  # noqa: E402

SECTIONS = ("script_vectors", "history_vectors", "classification_vectors")


def main(path="spec/test_vectors.json"):
    d = json.load(open(path, encoding="utf-8"))
    total = bad = 0
    for sec in SECTIONS:
        for v in d[sec]:
            total += 1
            got = assign_level(bytes.fromhex(v["script_pubkey"]), Evidence.from_json(v["evidence"]))
            if got != v["expected"]:
                bad += 1
                print(f"MISMATCH {v['id']}: expected {v['expected']}, got {got} | {v['description']}")
    print(f"level vectors: {total - bad}/{total} agree")
    return bad + run_extraction(d)


def _norm(ev):
    return (sorted(k.hex() for k in ev.published_keys), [s.hex() for s in ev.revealed_scripts],
            [(l.version, l.script.hex(), [h.hex() for h in l.path]) for l in ev.revealed_leaves])


def run_extraction(d):
    total = bad = 0
    for v in d["extraction_vectors"]:
        total += 1
        want = Evidence.from_json(v["expected_evidence"])
        problems = []
        try:
            got = extract(parse_tx(bytes.fromhex(v["tx"])), [bytes.fromhex(p) if p is not None else b"" for p in v["prevout_scripts"]],
                          v["bip360_active"])
        except ParseError as e:
            got, problems = Evidence(), [f"parse error: {e}"]
        g, w = _norm(got), _norm(want)
        for name, a, b in zip(("published_keys", "revealed_scripts", "revealed_leaves"), g, w):
            if a != b:
                problems.append(f"{name}: expected {b}, got {a}")
        got.complete = bool(v.get("classification_complete", False))
        for c in v["classifications"]:
            lvl = assign_level(bytes.fromhex(c["script_pubkey"]), got)
            if lvl != c["expected"]:
                problems.append(f"level for {c['script_pubkey'][:16]}..: expected {c['expected']}, got {lvl}")
        if problems:
            bad += 1
            print(f"MISMATCH {v['id']} ({v['description']}):")
            for pr in problems:
                print("    " + pr)
    print(f"extraction vectors: {total - bad}/{total} agree")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main(*sys.argv[1:]) else 0)
