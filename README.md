# BIP 362 vector check

An independent check of the BIP 362 (Output Public Key Exposure Classification) test vectors,
written from the specification text alone.

## What was checked, at which commits

| Input | Source | SHA-256 of the file |
| --- | --- | --- |
| BIP 362 text, version 0.8.1 | `duncan0k/bips@89b9ef8ea23564372654097ddc5e0618172a7a8d` (head of bitcoin/bips#2294 on 2026-12-09), `bip-0362.md` | `6fdb3e01...4df4883ca`* |
| Test vectors | `duncan0k/pubkey-exposure-classification@148e96180470a113fe326ba62279c3f39c648874`, `test_vectors.json` | `c9966ddf631f66039f925f6a858a0bd71373739c78b3bb8f640135e4df4883ca` |
| BIP 360 text (P2MR hashing and control block) | `bitcoin/bips@0eb2775bd8fffe05fabc61a6a263db0f9f503a1a`, `bip-0360.mediawiki` | `d010d3ec60bc04a049960b62939433a75301c57d88c9e77ecc9a48f4fd0cafcd` |

\* Full hash of `spec/bip-0362.md`: `6fdb3e014f48b64e8a44b3918be5500250aaf44ddea1dae7e27a17986f42ebc6`.

Copies are in `spec/`; `spec/PINNED.txt` records the commits.

## Method

* **Clean room.** The checker was written from the BIP 362 and BIP 360 texts. The reference
  implementation (`exposure_classification.py`) and its README were never downloaded or read; only
  `test_vectors.json` (CC0-1.0, data) was taken from that repository.
* **Standard library only.** RIPEMD-160 is implemented from the published algorithm and checked
  against its nine published test vectors and against `hashlib` where the build provides it
  (`tests/test_crypto.py`).
* **Where the text is silent,** the checker's choice is written down where it is made
  (`bip362check/script.py` for output templates; `bip362check/extract.py`, rules R1-R4, for which
  byte strings count as published public keys), so every mismatch can be traced to a reading.

Run: `python run_vectors.py`, `python tests/test_crypto.py`, `python tests/test_spec_edges.py`
(Python 3.10 or later, no packages).

## Results

| Set | Vectors | Agree |
| --- | --- | --- |
| Script vectors | 14 | 14 |
| History vectors | 20 | 20 |
| Classification vectors | 75 | 74 (C42, see finding 2) |
| Extraction vectors (evidence and levels) | 36 | 36, under readings R1-R4 (finding 1) |
| Own tests: primitives | 8 | 8 |
| Own tests: control-block boundary, annex threshold | 3 | 3 |

The 11 script vectors and 13 history rows printed in the BIP are all in `test_vectors.json`, with
the same expected levels. The factual statements the BIP makes about its vectors hold: every public
key is a valid secp256k1 point; the uncompressed P2PK key is the genesis coinbase key (HASH160
`62e907b1...8f18`); the compressed key is 3G with the right parity prefix; the P2TR program is G's
x-coordinate; the witness v2/16-byte and v16/40-byte programs have valid BIP 350 lengths.

## Findings

**1. The text does not say which byte strings are "published" public keys, and two faithful
readings disagree on four vectors.** Terminology defines a public key by its encodings and
"published" as "included in a confirmed transaction, in a `scriptPubKey`, a `scriptSig` or a
witness". The extraction vectors rely on four further rules that the text does not state:

* R1 the unit is the item (a data push or a witness item); bytes nested inside a pushed item are
  not rescanned unless the item is a revealed script or leaf (E-o, E-w);
* R2 SEC encodings (33/65 bytes) count in every item, including a revealed script that is itself
  a key (E-ac, C75);
* R3 a 32-byte x-only value counts only where consensus reads x-only keys: a P2TR output program,
  the internal key of a valid P2TR control block, a push in a revealed leaf, and a stack item of a
  P2TR or P2MR script-path spend (E-c, E-v, E-ab against E-x-wpkh, E-x-wsh, E-x-sig, E-x-output);
* R4 scripts are decoded up to the first truncated push, and OP_SUCCESSx or an unknown leaf
  version does not stop decoding (E-p, E-s, E-n, E-r).

With R1-R4 the checker agrees with all 36 extraction vectors, so the rules are consistent; they
are only unwritten. Reading Terminology literally, so that a valid x-coordinate counts as a key in
any item, changes four levels from `EXPOSED_ON_SPEND` to `EXPOSED_AT_REST` (E-x-wpkh, E-x-wsh,
E-x-sig, E-x-output). The literal reading errs towards exposure, so it is not unsafe, but it is
the kind of difference between tools the Motivation section sets out to remove. Suggestion: state
R1-R4 in Terminology, under "Published".

**2. The output-type templates are not defined (C42).** C42 is a pay-to-pubkey script whose key is
pushed with `OP_PUSHDATA1` (`4c21 <33-byte key> ac`) and expects `EXPOSED_AT_REST`. A checker that
recognises P2PK by the usual exact template (one direct push of 33 or 65 bytes, then
`OP_CHECKSIG`) classifies it as non-standard and, by the table's last row, `UNDETERMINED`. The text
supports either reading. Both map to the same Appendix A action (`MIGRATE`). Suggestion: say whether
P2PK and P2MS are recognised by exact template or by any push encoding, and whether P2MS requires
m <= n and n equal to the number of pushes.

**3. The P2MR annex threshold differs from BIP 360's wording, with no effect on any result.** BIP 362
sets the annex aside when a P2TR or P2MR witness has at least two items; BIP 360's Script Validation
does so for P2MR only with at least three. The readings differ only for a two-item P2MR witness
whose last item starts with `0x50`. Under BIP 360's reading that item is the control block, and
`0x50` has its lowest bit clear, so the control-byte rule refuses it; under BIP 362's, one item
remains. Either way nothing is revealed (`tests/test_spec_edges.py`). Suggestion: a sentence noting
the equivalence, or BIP 360's threshold for P2MR, and a vector for the case.

**4. Coverage.** No vector reaches the control-block length limit (m = 128 accepted, m = 129
refused; the largest control block in the extraction vectors is 97 bytes), or the two-item P2MR
witness of finding 3. The checker's own tests cover both. The hybrid-key parity rule is exercised
(C29, C30: a key on the curve whose `07` prefix contradicts its even y) but not stated in the text;
"hybrid encoding" implies it.

**5. Bookkeeping.** History vectors H11, H14 and H17 match BIP history rows 8, 10 and 7 word for
word, but their `bip` field is empty. The reference repository's copy of `bip-0362.md` is version
0.8.0; the pull request is at 0.8.1, whose changelog says the vectors did not change, which this
run is consistent with.

## Licence

Code: not yet chosen (decide before publishing). The files in `spec/` are copies of their sources
under those sources' licences: BIP 362, BSD-2-Clause or CC0-1.0; the vectors, CC0-1.0; BIP 360,
BSD-3-Clause.
