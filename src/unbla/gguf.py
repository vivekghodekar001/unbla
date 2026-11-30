"""GGUF counter: flatten over-nested metadata arrays.

BLA nests GGUF metadata arrays beyond REA's fixed 32-frame cap. This
module parses the metadata KV section and tensor infos, rewrites any
value nested deeper than a shallow limit as a JSON string, preserves
unchanged values byte-for-byte (no type re-inference), and recomputes
tensor-data alignment padding so the output stays loadable.
"""

from __future__ import annotations

import json
import struct

MAX_DEPTH = 8
DEFAULT_ALIGNMENT = 32

T_U8, T_I8, T_U16, T_I16, T_U32, T_I32, T_F32, T_BOOL, T_STRING, T_ARRAY, T_U64, T_I64, T_F64 = range(13)
_SCALAR_FMT = {T_U8: "<B", T_I8: "<b", T_U16: "<H", T_I16: "<h", T_U32: "<I",
               T_I32: "<i", T_F32: "<f", T_BOOL: "<B", T_U64: "<Q", T_I64: "<q", T_F64: "<d"}


class GgufError(ValueError):
    pass


def _read_string(data: bytes, pos: int) -> tuple[str, int]:
    if pos + 8 > len(data):
        raise GgufError("truncated GGUF string")
    length = struct.unpack_from("<Q", data, pos)[0]
    pos += 8
    if pos + length > len(data):
        raise GgufError("GGUF string overruns file")
    return data[pos:pos + length].decode("utf-8", "replace"), pos + length


def _write_string(value: str) -> bytes:
    encoded = value.encode()
    return struct.pack("<Q", len(encoded)) + encoded


def _read_value(data: bytes, pos: int, vtype: int):
    if vtype == T_STRING:
        return _read_string(data, pos)
    if vtype == T_ARRAY:
        if pos + 12 > len(data):
            raise GgufError("truncated GGUF array")
        elem_type = struct.unpack_from("<I", data, pos)[0]
        count = struct.unpack_from("<Q", data, pos + 4)[0]
        pos += 12
        items = []
        for _ in range(count):
            item, pos = _read_value(data, pos, elem_type)
            items.append(item)
        return items, pos
    if vtype not in _SCALAR_FMT:
        raise GgufError(f"unknown GGUF value type {vtype}")
    fmt = _SCALAR_FMT[vtype]
    size = struct.calcsize(fmt)
    if pos + size > len(data):
        raise GgufError("truncated GGUF scalar")
    return struct.unpack_from(fmt, data, pos)[0], pos + size


def _depth(value) -> int:
    if isinstance(value, list):
        return 1 + max((_depth(v) for v in value), default=0)
    return 0


def _align(offset: int, alignment: int) -> int:
    return (offset + alignment - 1) // alignment * alignment


def flatten_gguf(data: bytes) -> tuple[bytes, dict]:
    if data[:4] != b"GGUF":
        raise GgufError("not a GGUF file")
    if len(data) < 24:
        raise GgufError("truncated GGUF header")
    version, tensor_count, kv_count = struct.unpack_from("<IQQ", data, 4)
    pos = 24
    kvs = []  # (key, vtype, value, raw_value_bytes)
    alignment = DEFAULT_ALIGNMENT
    max_depth = 0
    for _ in range(kv_count):
        key, pos = _read_string(data, pos)
        if pos + 4 > len(data):
            raise GgufError("truncated GGUF KV")
        vtype = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        value_start = pos
        value, pos = _read_value(data, pos, vtype)
        raw = data[value_start:pos]
        max_depth = max(max_depth, _depth(value))
        if key == "general.alignment" and isinstance(value, int) and value > 0:
            alignment = value
        kvs.append((key, vtype, value, raw))

    # Tensor infos: name, n_dims, dims, type, offset. Keep raw bytes.
    tensor_info_start = pos
    for _ in range(tensor_count):
        _name, pos = _read_string(data, pos)
        if pos + 4 > len(data):
            raise GgufError("truncated tensor info")
        n_dims = struct.unpack_from("<I", data, pos)[0]
        pos += 4 + 8 * n_dims
        if pos + 12 > len(data):
            raise GgufError("truncated tensor info")
        pos += 4 + 8  # type + offset
    tensor_infos_raw = data[tensor_info_start:pos]
    old_data_start = _align(pos, alignment)
    if old_data_start > len(data):
        raise GgufError("GGUF tensor data start overruns file")
    tensor_data = data[old_data_start:]

    out = bytearray(b"GGUF" + struct.pack("<IQQ", version, tensor_count, kv_count))
    flattened = 0
    for key, vtype, value, raw in kvs:
        out += _write_string(key)
        if _depth(value) > MAX_DEPTH:
            out += struct.pack("<I", T_STRING)
            out += _write_string(json.dumps(value))
            flattened += 1
        else:
            out += struct.pack("<I", vtype)
            out += raw
    out += tensor_infos_raw
    new_data_start = _align(len(out), alignment)
    out += b"\x00" * (new_data_start - len(out))
    out += tensor_data

    report = {"kv_count": kv_count, "max_depth_before": max_depth,
              "values_flattened": flattened, "tensor_count": tensor_count,
              "alignment": alignment, "tensor_data_bytes": len(tensor_data),
              "data_start_before": old_data_start, "data_start_after": new_data_start}
    return bytes(out), report
