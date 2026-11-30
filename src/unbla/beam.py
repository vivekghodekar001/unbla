"""BEAM counter: keep standard chunks, drop decoy chunks.

BLA floods Erlang BEAM modules past REA's 64-chunk budget with decoy
chunks. Real modules use a known chunk vocabulary; dropping unknown
chunks restores the module to analyzable shape. The atom table is
parsed so the report names the module's atoms (first atom = module).
"""

from __future__ import annotations

import struct

STANDARD_CHUNKS = {
    b"Atom", b"AtU8", b"Code", b"StrT", b"ImpT", b"ExpT", b"FunT",
    b"LitT", b"LocT", b"Attr", b"CInf", b"Dbgi", b"Docs", b"Line",
    b"Type", b"Meta", b"ExDc", b"ExCk", b"Abst",
}


class BeamError(ValueError):
    pass


def _parse_atoms(payload: bytes, utf8: bool) -> list[str]:
    if len(payload) < 4:
        return []
    count = struct.unpack_from(">I", payload, 0)[0]
    pos = 4
    atoms = []
    for _ in range(count):
        if pos >= len(payload):
            break
        length = payload[pos]
        pos += 1
        atoms.append(payload[pos:pos + length].decode("utf-8" if utf8 else "latin1", "replace"))
        pos += length
    return atoms


def clean_beam(data: bytes) -> tuple[bytes, dict]:
    if data[:4] != b"FOR1" or data[8:12] != b"BEAM":
        raise BeamError("not a BEAM file")
    declared = struct.unpack_from(">I", data, 4)[0]
    if 8 + declared > len(data):
        raise BeamError("BEAM size overruns file")
    pos = 12
    kept = []
    atoms: list[str] = []
    report = {"chunks_before": 0, "chunks_after": 0, "decoy_chunks_removed": [],
              "kept_chunks": [], "atoms": []}
    while pos + 8 <= 8 + declared:
        chunk_id = data[pos:pos + 4]
        size = struct.unpack_from(">I", data, pos + 4)[0]
        padded = (size + 3) & ~3
        if pos + 8 + padded > len(data):
            raise BeamError("BEAM chunk overruns file")
        report["chunks_before"] += 1
        if chunk_id in STANDARD_CHUNKS:
            kept.append(data[pos:pos + 8 + padded])
            report["chunks_after"] += 1
            report["kept_chunks"].append(chunk_id.decode("latin1"))
            if chunk_id in (b"Atom", b"AtU8"):
                atoms = _parse_atoms(data[pos + 8:pos + 8 + size], chunk_id == b"AtU8")
        else:
            report["decoy_chunks_removed"].append(chunk_id.decode("latin1"))
        pos += 8 + padded
    report["atoms"] = atoms[:20]
    report["module"] = atoms[0] if atoms else None
    body = b"BEAM" + b"".join(kept)
    out = b"FOR1" + struct.pack(">I", len(body)) + body
    return out, report
