"""The evidence an implementation has gathered from the chain, in the shape test_vectors.json uses."""
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Leaf:
    version: int
    script: bytes
    path: List[bytes]


@dataclass
class Evidence:
    published_keys: List[bytes] = field(default_factory=list)
    revealed_scripts: List[bytes] = field(default_factory=list)
    revealed_leaves: List[Leaf] = field(default_factory=list)
    own_spend_count: Optional[int] = None
    complete: bool = False
    bip360_active: bool = False

    @staticmethod
    def from_json(e: dict) -> "Evidence":
        return Evidence(
            [bytes.fromhex(k) for k in e["published_keys"]],
            [bytes.fromhex(s) for s in e["revealed_scripts"]],
            [Leaf(l["version"], bytes.fromhex(l["script"]), [bytes.fromhex(h) for h in l["path"]])
             for l in e["revealed_leaves"]],
            e["own_spend_count"], e["complete"], e["bip360_active"])
