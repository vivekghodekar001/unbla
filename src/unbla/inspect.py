"""Artifact inspection: detect format and BLA indicators, read-only."""

from __future__ import annotations

import json
import sqlite3
import struct
from pathlib import Path

from . import asar, beam, gguf, js, pcap, safetensors, wasm


def detect_format(data: bytes, name: str = "") -> str:
    if data[:4] == b"\x00asm":
        return "wasm"
    if data[:4] == b"GGUF":
        return "gguf"
    if data[:4] == b"FOR1" and data[8:12] == b"BEAM":
        return "beam"
    if data[:15] == b"SQLite format 3":
        return "sqlite"
    if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"):
        return "pcap"
    suffix = Path(name).suffix.lower()
    if suffix == ".asar":
        return "asar"
    if suffix in (".js", ".mjs", ".cjs", ".ts"):
        return "js"
    if suffix == ".safetensors":
        return "safetensors"
    if len(data) >= 8:
        header_len = struct.unpack_from("<Q", data, 0)[0]
        if 0 < header_len <= len(data) - 8:
            try:
                header = json.loads(data[8:8 + header_len])
                if isinstance(header, dict) and "__metadata__" in header:
                    return "safetensors"
            except (json.JSONDecodeError, UnicodeDecodeError):
                pass
    return "unknown"


def inspect_file(path: str) -> dict:
    data = Path(path).read_bytes()
    fmt = detect_format(data, path)
    report: dict = {"file": path, "bytes": len(data), "format": fmt, "bla_indicators": []}
    try:
        if fmt == "wasm":
            info = wasm.analyze_wasm(data)
            report["detail"] = info
            if info["stub_exports"]:
                report["bla_indicators"].append(f"{len(info['stub_exports'])} stub exports")
            decoys = [c for c in info["custom_sections"] if c != "name"]
            if decoys:
                report["bla_indicators"].append(f"custom sections: {decoys}")
        elif fmt == "gguf":
            _, info = gguf.flatten_gguf(data)
            report["detail"] = info
            if info["max_depth_before"] > 32:
                report["bla_indicators"].append(f"metadata nesting depth {info['max_depth_before']} > 32")
        elif fmt == "safetensors":
            _, info = safetensors.flatten_safetensors(data)
            report["detail"] = info
            if info["metadata_depth_before"] > 32:
                report["bla_indicators"].append(f"metadata nesting depth {info['metadata_depth_before']} > 32")
        elif fmt == "asar":
            _, info = asar.extract_all(data)
            report["detail"] = info
            if info["header_padding_bytes"] > 1024 * 1024:
                report["bla_indicators"].append(
                    f"header padding {info['header_padding_bytes']} bytes")
        elif fmt == "beam":
            _, info = beam.clean_beam(data)
            report["detail"] = info
            if info["chunks_before"] > 64:
                report["bla_indicators"].append(f"{info['chunks_before']} chunks > 64 budget")
            if info["decoy_chunks_removed"]:
                report["bla_indicators"].append(f"decoy chunks: {info['decoy_chunks_removed']}")
        elif fmt == "pcap":
            _, info = pcap.filter_pcap(data)
            report["detail"] = info
            if info["flood_packets_dropped"]:
                report["bla_indicators"].append(
                    f"{info['flood_packets_dropped']} DNS flood packets")
        elif fmt == "sqlite":
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            generated = []
            for table in tables:
                for row in conn.execute(f'PRAGMA table_xinfo("{table}")'):
                    if row[6]:
                        generated.append(f"{table}.{row[1]}")
            conn.close()
            report["detail"] = {"tables": tables, "generated_columns": generated}
            if generated:
                report["bla_indicators"].append(f"generated columns (check for traps): {generated}")
        elif fmt == "js":
            source = data.decode("utf-8", "replace")
            _, inline = js.inline_string_decoders(source)
            report["detail"] = {"decoders": inline,
                                "xor_candidates": js.xor_candidates(source)[:5],
                                "source_map": js.check_source_map(source)}
            if inline["decoders_found"]:
                report["bla_indicators"].append("string-array decoder present")
            if report["detail"]["source_map"].get("honey_suspected"):
                report["bla_indicators"].append("honey source map suspected")
    except Exception as exc:  # inspection must report, not crash
        report["error"] = f"{type(exc).__name__}: {exc}"
    report["counter"] = {
        "wasm": "unbla wasm", "gguf": "unbla gguf", "safetensors": "unbla safetensors",
        "asar": "unbla asar", "beam": "unbla beam", "pcap": "unbla pcap",
        "sqlite": "unbla sqlite", "js": "unbla js",
    }.get(fmt)
    return report
