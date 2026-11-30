"""Safetensors counter: flatten over-nested metadata, validate tensors.

BLA nests safetensors `__metadata__` JSON beyond REA's fixed 32-level
cap while keeping tensors intact and the file HF-loadable. Flattening
the metadata to shallow dotted keys restores analyzability. Tensor
entries are validated (offsets inside the file, byte size matches
dtype x shape for known dtypes) and tensor bytes are preserved exactly.
"""

from __future__ import annotations

import json
import struct

MAX_DEPTH = 8

_DTYPE_BYTES = {"F64": 8, "I64": 8, "U64": 8, "F32": 4, "I32": 4, "U32": 4,
                "F16": 2, "BF16": 2, "I16": 2, "U16": 2, "I8": 1, "U8": 1, "BOOL": 1}


class SafetensorsError(ValueError):
    pass


def _flatten(value, prefix: str, depth: int, out: dict) -> None:
    if depth >= MAX_DEPTH or not isinstance(value, (dict, list)):
        out[prefix] = value if isinstance(value, str) else json.dumps(value)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            _flatten(item, f"{prefix}.{key}" if prefix else str(key), depth + 1, out)
    else:
        for i, item in enumerate(value):
            _flatten(item, f"{prefix}[{i}]", depth + 1, out)


def _depth(value) -> int:
    if isinstance(value, dict):
        return 1 + max((_depth(v) for v in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((_depth(v) for v in value), default=0)
    return 0


def _validate_tensors(header: dict, tensor_bytes_len: int) -> list[str]:
    problems = []
    for name, info in header.items():
        if name == "__metadata__":
            continue
        try:
            start, end = info["data_offsets"]
        except (KeyError, TypeError, ValueError):
            problems.append(f"{name}: missing data_offsets")
            continue
        if start < 0 or end < start or end > tensor_bytes_len:
            problems.append(f"{name}: offsets [{start},{end}) outside {tensor_bytes_len} tensor bytes")
            continue
        dtype = info.get("dtype")
        shape = info.get("shape", [])
        if dtype in _DTYPE_BYTES and all(isinstance(d, int) for d in shape):
            count = 1
            for dim in shape:
                count *= dim
            expected = count * _DTYPE_BYTES[dtype]
            if end - start != expected:
                problems.append(f"{name}: {end - start} bytes != {expected} for {dtype}{shape}")
    return problems


def flatten_safetensors(data: bytes) -> tuple[bytes, dict]:
    if len(data) < 8:
        raise SafetensorsError("file too small to be safetensors")
    header_len = struct.unpack_from("<Q", data, 0)[0]
    if 8 + header_len > len(data):
        raise SafetensorsError("safetensors header overruns file")
    try:
        header = json.loads(data[8:8 + header_len])
    except json.JSONDecodeError as exc:
        raise SafetensorsError(f"safetensors header invalid: {exc}") from exc
    tensor_bytes = data[8 + header_len:]

    problems = _validate_tensors(header, len(tensor_bytes))
    metadata = header.get("__metadata__", {})
    before = _depth(metadata)
    flat: dict = {}
    _flatten(metadata, "", 0, flat)
    header["__metadata__"] = {k: v if isinstance(v, str) else json.dumps(v)
                               for k, v in flat.items()}

    new_header = json.dumps(header).encode()
    new_header += b" " * ((-len(new_header)) % 8)
    out = struct.pack("<Q", len(new_header)) + new_header + tensor_bytes
    report = {"metadata_depth_before": before,
              "metadata_depth_after": _depth(header["__metadata__"]),
              "tensors_preserved": len([k for k in header if k != "__metadata__"]),
              "tensor_validation_problems": problems,
              "tensor_bytes_preserved": out.endswith(tensor_bytes) if tensor_bytes else True}
    return out, report
