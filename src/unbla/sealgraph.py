"""Seal-graph analysis for BLA self-seal / sidecar entanglement.

BLA binds sibling artifacts by embedding SHA-256 digests of each file
inside the others, so stripping a decoy breaks runtime checks. For
analysis you do not need to break the seal — you need to *map* it:
which digest references which sibling, and which digests match
nothing (decoys or external references). This module builds that map
for a directory or an ASAR archive without modifying anything.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from . import asar

_DIGEST_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


def _collect_files(path: str) -> dict[str, bytes]:
    target = Path(path)
    if target.is_dir():
        files = {}
        for file in sorted(target.rglob("*")):
            if file.is_file():
                files[str(file.relative_to(target))] = file.read_bytes()
        return files
    data = target.read_bytes()
    if target.suffix.lower() == ".asar":
        files, _ = asar.extract_all(data)
        return files
    return {target.name: data}


def seal_graph(path: str) -> dict:
    files = _collect_files(path)
    hashes = {name: hashlib.sha256(content).hexdigest() for name, content in files.items()}
    by_hash = {digest: name for name, digest in hashes.items()}

    edges = []
    unmatched = []
    for name, content in files.items():
        text = content.decode("latin1")
        for digest in sorted({d.lower() for d in _DIGEST_RE.findall(text)}):
            if digest == hashes[name]:
                continue  # self-reference, not a sibling seal
            target = by_hash.get(digest)
            if target:
                edges.append({"referenced_in": name, "digest": digest, "matches": target})
            else:
                unmatched.append({"referenced_in": name, "digest": digest})
    return {
        "files": sorted(files),
        "file_hashes": hashes,
        "seal_edges": edges,
        "unmatched_digests": unmatched,
        "entangled": bool(edges),
    }
