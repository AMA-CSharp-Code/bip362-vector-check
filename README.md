# BIP 362 vector check

An independent check of the test vectors of BIP 362, "Output Public Key Exposure Classification"
(bitcoin/bips pull request 2294), made from the specification text.

**Result.** 144 of the 145 published vectors agree with a checker written from the text. The one
that differs (C42) follows from an output template the text does not define. The vectors that
extract evidence from transactions agree only under five rules that the text does not state, and
a literal reading of the text gives a different level for four of them.

## Inputs

| Input | Source | SHA-256 of the file |
| --- | --- | --- |
| BIP 362 text, version 0.8.1 | `duncan0k/bips@89b9ef8ea23564372654097ddc5e0618172a7a8d`, `bip-0362.md` (head of pull request 2294 on 2026-12-09) | `6fdb3e014f48b64e8a44b3918be5500250aaf44ddea1dae7e27a17986f42ebc6` |
| Test vectors | `duncan0k/pubkey-exposure-classification@148e96180470a113fe326ba62279c3f39c648874`, `test_vectors.json` | `c9966ddf631f66039f925f6a858a0bd71373739c78b3bb8f640135e4df4883ca` |
| BIP 360 text (P2MR hashing, control block) | `bitcoin/bips@0eb2775bd8fffe05fabc61a6a263db0f9f503a1a`, `bip-0360.mediawiki` | `d010d3ec60bc04a049960b62939433a75301c57d88c9e77ecc9a48f4fd0cafcd` |

Copies are in `spec/`, stored byte for byte; `spec/PINNED.txt` records the commits.

## Method

* **Written from the text.** The checker follows the BIP 362 and BIP 360 texts. The reference
  implementation (`exposure_classification.py`) and that repository's README were never downloaded
  or read. Three things were taken from that repository: `test_vectors.json` (CC0-1.0, data), the
  list of its file names, and its copy of `bip-0362.md`, fetched only to compare versions (kept as
  `spec/ref-repo-bip-0362.md`).
* **Not blind to the vectors.** The vector descriptions and several vectors were read before the
  transaction-extraction code was written, and where the text was silent the reading that the
  vectors expect was adopted and written down (R1 to R5 below). Agreement on those points shows
  that the vectors are consistent with one another, not that the text determines them.
* **Standard library only.** RIPEMD-160 is implemented from the published algorithm and checked
  against its nine published test vectors (`tests/test_crypto.py`).
* **Ablation.** `ablate.py` changes one rule at a time and lists the vectors whose result changes.
  A vector is cited for a rule below only if it appears there for that rule.
* **Platforms.** Python 3.14.3 on Windows 11 and Python 3.10.12 on Ubuntu 22.04. Both give the
  same output. The Ubuntu build has no RIPEMD-160 in `hashlib`, so the implementation here is the
  only one in use there.

Run, with no packages installed:

    python run_vectors.py
    python ablate.py
    python tests/test_crypto.py
    python tests/test_spec_edges.py

`run_vectors.py` exits with status 1 because of C42.

## Results

| Set | Vectors | Agree |
| --- | ---: | --- |
| Script vectors | 14 | 14 |
| History vectors | 20 | 20 |
| Classification vectors | 75 | 74; C42 differs (finding 2) |
| Extraction vectors: evidence and the levels that follow from it | 36 | 36 |
| This repository's tests of its primitives | 8 | 8 |
| This repository's tests of cases no vector reaches | 9 | 9 |

The 11 script vectors printed in the BIP are in `test_vectors.json` with the same description,
script and level, and its 13 history rows are there word for word with the same level.

The statements the BIP makes about its printed vectors hold: every public key in them is a valid
secp256k1 point; the uncompressed P2PK key is the genesis coinbase key (HASH160
`62e907b15cbf27d5425399ebf6f0fb50ebb88f18`); the compressed P2PK key is 3G; the P2TR program is the
x-coordinate of G; the witness version 2, 16-byte and version 16, 40-byte programs have lengths
BIP 350 allows.

## Earlier checks in the pull request

* strangerschool reported an independent implementation of version 0.8.0 on 2026-12-06 (142 of 145
  after fixes), with first-run differences on C34, C35 and C75 and a question about which
  `scriptSig` item is the revealed redeem script. Commit 50fa9ea answered that question in the
  text, and this check agrees with the text as it now stands (E-w, E-ad).
* hunterinvariants ran the reference classifier on bare multisig scripts with an invalid key and
  on a P2WPKH script under three histories (2026-12-05 and 2026-12-07). The first led to the
  Limitations entry on bare multisig.

This check adds the 0.8.1 text, the ablation, and findings 1 to 4. Finding 1 includes the case
strangerschool met in C75. On 2026-12-09 the whole discussion of pull request 2294 was read (23
comments, 9 review summaries, 141 review comments), and the Delving Bitcoin threads 2866 and 3088 and the
mailing-list thread linked from the BIP header were searched for the subjects of the findings.
None of them raises findings 2, 3 or 4, or the x-only part of finding 1.

## Findings

**1. The text does not say which byte strings in a transaction are published public keys.**
Terminology defines a public key by its encodings, and "published" as "included in a confirmed
transaction, in a `scriptPubKey`, a `scriptSig` or a witness". The vectors expect five further
rules. For each, the vectors named are those whose result changes when the rule is changed.

* R1. The unit is the item: a data push of a script, or a witness stack item. Bytes inside a
  pushed item are not searched again, unless the item is a revealed script or leaf (E-o).
* R2. A compressed, uncompressed or hybrid encoding counts in every item, including a revealed
  script that is, as a whole, such an encoding (C75, E-ac).
* R3. A 32-byte x-only value counts only in three places: a push in a revealed leaf script (13
  vectors, among them E-c and E-d); the internal key of a P2TR control block that meets the length
  rule (12 vectors, among them E-n and E-s); and a stack item of a P2TR or P2MR script-path spend
  (E-ab). It does not count in a `scriptSig` push, a P2WPKH or P2WSH witness item, or a push in
  an output script other than a P2TR program (E-x-sig, E-x-wpkh, E-x-wsh, E-x-output).
* R4. A script is decoded up to the first push that runs past its end, and the pushes before that
  count (E-p). An `OP_SUCCESSx` opcode does not stop decoding (E-s). A leaf with an unknown leaf
  version still publishes its keys (E-n, E-r).
* R5. A classifier that is given a revealed script or leaf treats the keys in it as published,
  even when its evidence lists no published key (C73, C74, C75).

Under R1 to R5 the checker agrees with every vector but C42. Under the literal reading of
Terminology, in which a valid x-coordinate in any item is a public key, the extracted evidence
differs in five vectors (E-w-wsh and the four E-x vectors) and the level differs in the four E-x
vectors: `EXPOSED_AT_REST` where the vectors expect `EXPOSED_ON_SPEND`. That reading reports more
exposure, not less, so it gives no false assurance; but two tools that follow the text would
report different levels for the same output, which is what the Motivation sets out to prevent.
Suggestion: state the five rules under "Published" in Terminology.

**2. The output-type templates are not defined (C42).** C42 is a pay-to-pubkey script whose key
is pushed with `OP_PUSHDATA1` (`4c21`, the 33-byte key, `ac`), and it expects `EXPOSED_AT_REST`. A
checker that recognises P2PK by the usual template (one direct push of 33 or 65 bytes, then
`OP_CHECKSIG`) treats the script as non-standard and assigns `UNDETERMINED` from the last row of
the type table. The text supports both readings. Accepting any push opcode for the key makes C42
agree and changes no other vector. Both levels have the same Appendix A action, `MIGRATE`.
Suggestion: say whether P2PK and P2MS are recognised by exact template or with any push opcode,
and what P2MS requires of m, n and the number of pushes.

**3. The annex rule for P2MR is worded differently from BIP 360, with no effect on any level.**
BIP 362 sets the annex aside when the witness of a P2TR or P2MR spend has at least two items.
BIP 360 does so for P2MR only when it has at least three. The two differ only for a two-item P2MR
witness whose last item begins with `0x50`. Under BIP 360 that item is the control block, and
because `0x50` has its lowest bit clear, the control-byte rule refuses it. Under BIP 362 one item
remains. In both cases nothing is revealed (`tests/test_spec_edges.py`; no vector changes when
the BIP 360 threshold is used). Suggestion: use the BIP 360 threshold for P2MR, or note that the
outcome is the same.

**4. Three rules have no vector.**

* The control-block length limit: m = 128 is accepted and m = 129 refused. The longest final
  witness item of a P2TR or P2MR spend in the extraction vectors is 97 bytes.
* The two-item P2MR witness of finding 3.
* The post-quantum leaf exception. Under the consensus rules in force no leaf can require a
  post-quantum signature, so no vector can reach it without a stated assumption. The tests here
  supply the assumption and check the four outcomes the text gives: such a leaf does not disclose
  a matching output; a leaf whose requirement cannot be told gives `UNDETERMINED`, unless another
  revealed leaf discloses the output; and a depth-zero match discloses in every case.

The parity rule for hybrid keys does have vectors (C29 and C30 use a point on the curve whose `07`
prefix contradicts its even y, and both change if the parity is not checked), but the text does
not state it. "Hybrid encoding" implies it.

**5. Minor.** History vectors H17, H11 and H14 are the BIP's history rows 7, 8 and 10 word for
word, but their `bip` field is empty; the other ten rows are tagged. The reference repository's
copy of `bip-0362.md` is version 0.8.0. The 0.8.1 changelog says no test vector changed, and this
run is consistent with that.

*Correction (2026-12-09).* The first sentence of finding 5 is wrong. Rows 7 and 10 are tagged
(`history-07`, `history-10`) on classifications inside extraction vector E-y, and row 8
(`history-08`) on a classification inside E-i. Those transactions reveal the leaves the rows
depend on. H17, H14 and H11 repeat the rows without a tag. This check looked only at the top-level
`bip` field of the history vectors. Its numbers are not affected.

## Response from the vector author (2026-12-09)

duncan0k replied on pull request 2294 and updated the reference repository to 0.8.1 in commit
`735bb6fc7022ef3f644e7b27fe92083ddb5e60b7`. The BIP text and the 145 vectors stay as they are for
now. The reference README now states R1 to R5 and the P2PK and bare-multisig templates. The
templates allow any push opcode for a key, which settles C42 and C43. The reply agrees that
findings 3 and 4 hold. Stating the rules and templates in the BIP and adding vectors for finding 4
are noted for a later revision. The correction to finding 5 above follows the reply.

Rerun against that commit:

* `bip-0362.md` is byte-identical to the pinned copy (SHA-256 `6fdb3e01…f42ebc6`).
* In `test_vectors.json` only `extraction_notes` differs (SHA-256 now
  `625d77388e292d5c11cb607824277b0bdfbf6031e76b16ff06ad2bd28b9edc9a`).
* The result is unchanged: 108 of 109 level vectors agree (C42 differs), and 36 of 36 extraction
  vectors agree.

The pinned inputs in `spec/` are not changed.

## Limits of this check

* One implementer wrote and audited it. The first run of the level vectors agreed on 105 of 109;
  three of the four differences (C73 to C75) were removed by adopting R5, and the fourth is C42.
* The extraction vectors are, in their author's words, "transaction-shaped parser fixtures, not
  valid confirmed transactions". Nothing here was run against the chain.
* The literal reading in finding 1 is one alternative reading. Others may exist.
* Agreement with the vectors says nothing about whether the classification is the right one.

## Files

| Path | Contents |
| --- | --- |
| `bip362check/crypto.py` | SHA-256, RIPEMD-160, tagged hashes, secp256k1 point and key-encoding checks |
| `bip362check/script.py` | Script decoding and the output-type templates |
| `bip362check/evidence.py` | The evidence record the vectors use |
| `bip362check/classify.py` | Level assignment |
| `bip362check/extract.py` | Evidence from a transaction; R1 to R5 |
| `run_vectors.py`, `ablate.py` | The vector run and the ablations |
| `tests/` | Primitive tests and the cases no vector reaches |
| `spec/` | The pinned inputs |

## Licence

The code (`bip362check/`, `run_vectors.py`, `ablate.py`, `tests/`) is under the MIT licence; see
`LICENSE`. This README is under CC BY 4.0. The files in `spec/` are copies under their sources'
licences: BIP 362, BSD-2-Clause or CC0-1.0; the vectors, CC0-1.0; BIP 360, BSD-3-Clause.
