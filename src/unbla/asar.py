"""ASAR counter: extract real files, ignore header padding.

BLA pads the ASAR header past REA's 16 MiB default so the archive is
rejected before any file is read. The header is just a JSON tree with
offsets; padding does not change the tree. This module validates the
pickle framing, parses the JSON header directly (no size budget),
checks every file's offset/size against the archive, handles unpacked
files and links honestly, and extracts with path-traversal protection.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path


class AsarError(ValueError):
    pass


def parse_asar(data: bytes) -> tuple[dict, int, dict]:
    """Return (header tree, data start offset, framing info)."""
    if len(data) < 16:
        raise AsarError("file too small to be ASAR")
    header_size = struct.unpack_from("<I", data, 4)[0]
    data_start = 8 + header_size
    if data_start > len(data):
        raise AsarError("ASAR header size overruns file")
    json_start = data.find(b'{"files"')
    if json_start < 0:
        json_start = data.find(b"{")
    if json_start < 0 or json_start >= data_start:
        raise AsarError("ASAR JSON header not found")
    try:
        tree, json_end = json.JSONDecoder().raw_decode(data[json_start:data_start].decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise AsarError(f"ASAR JSON header invalid: {exc}") from exc
    framing = {
        "header_size": header_size,
        "json_bytes": json_end,
        "header_padding_bytes": data_start - (json_start + json_end),
        "archive_bytes": len(data),
    }
    return tree, data_start, framing


def _walk(tree: dict, prefix: str = ""):
    for name, node in tree.get("files", {}).items():
        path = f"{prefix}{name}"
        if "files" in node:
            yield from _walk(node, path + "/")
        else:
            yield path, node


def list_files(tree: dict) -> list[str]:
    return [path for path, _ in _walk(tree)]


def extract_all(data: bytes) -> tuple[dict[str, bytes], dict]:
    tree, data_start, framing = parse_asar(data)
    files: dict[str, bytes] = {}
    skipped = {"unpacked": [], "links": [], "invalid": []}
    integrity = {"verified": [], "mismatched": []}
    for path, node in _walk(tree):
        if node.get("unpacked"):
            skipped["unpacked"].append(path)
            continue
        if "link" in node:
            skipped["links"].append(path)
            continue
        try:
            offset = data_start + int(node["offset"])
            size = int(node["size"])
        except (KeyError, TypeError, ValueError):
            skipped["invalid"].append(path)
            continue
        if offset < data_start or offset + size > len(data):
            skipped["invalid"].append(path)
            continue
        files[path] = data[offset:offset + size]
        node_integrity = node.get("integrity") or {}
        expected = node_integrity.get("hash")
        if expected and str(node_integrity.get("algorithm", "SHA256")).upper() == "SHA256":
            actual = hashlib.sha256(files[path]).hexdigest()
            (integrity["verified"] if actual == expected else integrity["mismatched"]).append(path)
    report = {**framing, "files_extracted": len(files), "skipped": skipped,
              "integrity": integrity}
    return files, report


def write_extracted(files: dict[str, bytes], base: str | Path) -> list[str]:
    """Write extracted files under base, refusing path traversal."""
    base_path = Path(base).resolve()
    written = []
    for path, content in files.items():
        target = (base_path / path).resolve()
        if base_path != target and base_path not in target.parents:
            raise AsarError(f"refusing path traversal: {path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        written.append(path)
    return written
