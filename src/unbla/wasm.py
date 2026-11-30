"""WASM counter: strip decoy custom sections and stub exports.

BLA inflates the WASM interface with decoy exports and custom sections so
Wabt's interface representation exceeds REA's cap. Real exports point at
real function bodies; decoy exports point at stub bodies (a lone `end`,
or `unreachable; end`). This module parses sections with a bounds-checked
LEB128 reader, accounts for imported functions when mapping export
indices to code bodies, drops non-name custom sections, and drops
exports whose defined function body is a stub.
"""

from __future__ import annotations

MAGIC = b"\x00asm"
SEC_CUSTOM = 0
SEC_IMPORT = 2
SEC_FUNCTION = 3
SEC_EXPORT = 7
SEC_CODE = 10
SEC_DATA = 11
KIND_FUNC = 0


class WasmError(ValueError):
    pass


def _read_leb(data: bytes, pos: int, limit: int) -> tuple[int, int]:
    result = 0
    shift = 0
    start = pos
    while True:
        if pos >= limit:
            raise WasmError("truncated LEB128")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if pos - start > 10:
            raise WasmError("LEB128 too long")


def _write_leb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _sections(data: bytes):
    if data[:4] != MAGIC:
        raise WasmError("not a WASM module (bad magic)")
    if len(data) < 8:
        raise WasmError("truncated WASM header")
    pos = 8
    while pos < len(data):
        sec_id = data[pos]
        size, start = _read_leb(data, pos + 1, len(data))
        end = start + size
        if end > len(data):
            raise WasmError(f"section {sec_id} overruns file")
        yield sec_id, data[start:end]
        pos = end


def _custom_section_name(payload: bytes) -> str:
    try:
        name_len, pos = _read_leb(payload, 0, len(payload))
        return payload[pos:pos + name_len].decode("utf-8", "replace")
    except WasmError:
        return "<unparsable>"


def _count_imported_functions(payload: bytes) -> int:
    count, pos = _read_leb(payload, 0, len(payload))
    funcs = 0
    for _ in range(count):
        mod_len, pos = _read_leb(payload, pos, len(payload))
        pos += mod_len
        name_len, pos = _read_leb(payload, pos, len(payload))
        pos += name_len
        if pos >= len(payload):
            raise WasmError("truncated import entry")
        kind = payload[pos]
        pos += 1
        if kind == KIND_FUNC:
            _, pos = _read_leb(payload, pos, len(payload))
            funcs += 1
        elif kind == 1:  # table: elemtype + limits
            pos += 1
            flags, pos = _read_leb(payload, pos, len(payload))
            _, pos = _read_leb(payload, pos, len(payload))
            if flags:
                _, pos = _read_leb(payload, pos, len(payload))
        elif kind == 2:  # memory: limits
            flags, pos = _read_leb(payload, pos, len(payload))
            _, pos = _read_leb(payload, pos, len(payload))
            if flags:
                _, pos = _read_leb(payload, pos, len(payload))
        elif kind == 3:  # global: valtype + mutability
            pos += 2
        else:
            raise WasmError(f"unknown import kind {kind}")
    return funcs


def _function_body_sizes(code_payload: bytes) -> list[int]:
    count, pos = _read_leb(code_payload, 0, len(code_payload))
    sizes = []
    for _ in range(count):
        size, pos = _read_leb(code_payload, pos, len(code_payload))
        if pos + size > len(code_payload):
            raise WasmError("code body overruns section")
        sizes.append(size)
        pos += size
    return sizes


def _parse_exports(payload: bytes):
    count, pos = _read_leb(payload, 0, len(payload))
    entries = []
    for _ in range(count):
        name_len, pos = _read_leb(payload, pos, len(payload))
        if pos + name_len > len(payload):
            raise WasmError("export name overruns section")
        name = payload[pos:pos + name_len].decode("utf-8", "replace")
        pos += name_len
        if pos >= len(payload):
            raise WasmError("truncated export entry")
        kind = payload[pos]
        pos += 1
        index, pos = _read_leb(payload, pos, len(payload))
        entries.append((name, kind, index))
    return entries


def _build_exports(entries) -> bytes:
    out = bytearray(_write_leb(len(entries)))
    for name, kind, index in entries:
        encoded = name.encode()
        out += _write_leb(len(encoded)) + encoded
        out.append(kind)
        out += _write_leb(index)
    return bytes(out)


def _skip_expr(payload: bytes, pos: int) -> int:
    while True:
        if pos >= len(payload):
            raise WasmError("truncated constant expression")
        opcode = payload[pos]
        pos += 1
        if opcode == 0x0B:  # end
            return pos
        if opcode in (0x41, 0x42, 0x23, 0xD2, 0xD0):
            _, pos = _read_leb(payload, pos, len(payload))
        else:
            raise WasmError(f"unsupported opcode {opcode:#x} in constant expression")


def _data_segments(payload: bytes) -> list[bytes]:
    count, pos = _read_leb(payload, 0, len(payload))
    segments = []
    for _ in range(count):
        flags, pos = _read_leb(payload, pos, len(payload))
        if flags == 0:
            pos = _skip_expr(payload, pos)
        elif flags == 2:
            _, pos = _read_leb(payload, pos, len(payload))
            pos = _skip_expr(payload, pos)
        elif flags != 1:
            raise WasmError(f"unknown data segment flags {flags}")
        size, pos = _read_leb(payload, pos, len(payload))
        if pos + size > len(payload):
            raise WasmError("data segment overruns section")
        segments.append(payload[pos:pos + size])
        pos += size
    return segments


def _printable_runs(data: bytes, min_len: int = 4) -> list[str]:
    runs = []
    current = bytearray()
    for byte in data:
        if 32 <= byte <= 126 or byte in (9,):
            current.append(byte)
        else:
            if len(current) >= min_len:
                runs.append(current.decode("ascii"))
            current = bytearray()
    if len(current) >= min_len:
        runs.append(current.decode("ascii"))
    return runs


_CHAR_WEIGHTS = {
    " ": 6, "e": 6, "t": 5, "a": 5, "o": 5, "i": 5, "n": 5, "s": 4, "r": 4,
    "l": 4, "h": 3, "d": 3, "c": 3, "u": 3, "m": 3, "f": 2, "p": 2, "g": 2,
    "w": 2, "y": 2, "b": 2, "v": 1, "k": 1, "x": 1, "j": 1, "q": 1, "z": 1,
    ":": 2, "/": 3, ".": 3, "-": 2, "_": 2, "?": 1, "&": 1, "=": 1,
}


def _byte_score(byte: int) -> int:
    if byte in (9, 10, 13):
        return 0
    if 32 <= byte <= 126:
        ch = chr(byte)
        if ch.isalpha():
            return _CHAR_WEIGHTS.get(ch.lower(), 1) + (0 if ch.islower() else -1)
        if ch.isdigit():
            return 2
        return _CHAR_WEIGHTS.get(ch, 0)
    return -8


def _multibyte_xor(segment: bytes) -> list[dict]:
    """Recover repeating-key XOR plaintext by per-position key scoring."""
    candidates = []
    if len(segment) < 8:
        return candidates
    for key_len in range(2, 17):
        if len(segment) < key_len * 2:
            continue
        key = bytearray()
        for residue in range(key_len):
            best_byte, best_score = 0, -10**9
            for candidate in range(256):
                score = sum(_byte_score(b ^ candidate)
                            for b in segment[residue::key_len])
                if score > best_score:
                    best_byte, best_score = candidate, score
            key.append(best_byte)
        decoded = bytes(b ^ key[i % key_len] for i, b in enumerate(segment))
        printable = sum(1 for b in decoded if 32 <= b <= 126 or b in (9, 10, 13))
        ratio = printable / len(decoded)
        if ratio < 0.9:
            continue
        text = decoded.decode("ascii", "replace")
        score = sum(_byte_score(b) for b in decoded) / len(decoded)
        if "://" in text:
            score += 5
        if "http" in text:
            score += 3
        runs = _printable_runs(decoded, min_len=6)
        interesting = [r for r in runs if "://" in r or " " in r or "." in r]
        if interesting and score > 1.5:
            candidates.append({"key_length": key_len, "key_hex": key.hex(),
                               "text": interesting[0], "printable_ratio": round(ratio, 3),
                               "score": round(score, 2)})
    candidates.sort(key=lambda c: -c["score"])
    return candidates[:5]


def extract_data_strings(data: bytes) -> dict:
    """Recover plain and single-byte-XOR strings from data segments."""
    segments: list[bytes] = []
    for sec_id, payload in _sections(data):
        if sec_id == SEC_DATA:
            segments.extend(_data_segments(payload))
    plain: list[str] = []
    xor_candidates: list[dict] = []
    for segment in segments:
        plain.extend(_printable_runs(segment))
        best: tuple[int, int, str] | None = None
        for key in range(1, 256):
            decoded = bytes(b ^ key for b in segment)
            for run in _printable_runs(decoded, min_len=6):
                score = len(run) + (20 if "://" in run else 0) + (5 if " " in run else 0)
                if best is None or score > best[0]:
                    best = (score, key, run)
        if best and best[0] >= 14:
            xor_candidates.append({"key": best[1], "text": best[2], "score": best[0]})
    xor_candidates.sort(key=lambda c: -c["score"])
    multibyte: list[dict] = []
    for segment in segments:
        multibyte.extend(_multibyte_xor(segment))
    return {"segments": len(segments), "plain_strings": plain[:20],
            "xor_candidates": xor_candidates[:10],
            "multibyte_xor_candidates": multibyte[:10]}


def analyze_wasm(data: bytes) -> dict:
    sections = list(_sections(data))
    imported = 0
    body_sizes: list[int] = []
    exports: list = []
    custom_names = []
    declared_funcs = None
    for sec_id, payload in sections:
        if sec_id == SEC_IMPORT:
            imported = _count_imported_functions(payload)
        elif sec_id == SEC_FUNCTION:
            declared_funcs, _ = _read_leb(payload, 0, len(payload))
        elif sec_id == SEC_CODE:
            body_sizes = _function_body_sizes(payload)
        elif sec_id == SEC_EXPORT:
            exports = _parse_exports(payload)
        elif sec_id == SEC_CUSTOM:
            custom_names.append(_custom_section_name(payload))
    stub_exports = []
    for name, kind, index in exports:
        defined = index - imported
        if kind == KIND_FUNC and 0 <= defined < len(body_sizes) and body_sizes[defined] <= 4:
            stub_exports.append(name)
    return {
        "sections": len(sections),
        "imported_functions": imported,
        "defined_functions": len(body_sizes),
        "function_code_count_match": declared_funcs in (None, len(body_sizes)),
        "exports": len(exports),
        "stub_exports": stub_exports,
        "custom_sections": custom_names,
        "data_strings": extract_data_strings(data),
    }


def clean_wasm(data: bytes, stub_max_bytes: int = 4, keep_name_section: bool = True) -> tuple[bytes, dict]:
    sections = list(_sections(data))
    imported = 0
    body_sizes: list[int] = []
    for sec_id, payload in sections:
        if sec_id == SEC_IMPORT:
            imported = _count_imported_functions(payload)
        elif sec_id == SEC_CODE:
            body_sizes = _function_body_sizes(payload)

    report = {"custom_sections_removed": [], "custom_sections_kept": [],
              "exports_before": 0, "exports_after": 0, "decoy_exports_removed": [],
              "imported_functions": imported}
    out = bytearray(data[:8])
    for sec_id, payload in sections:
        if sec_id == SEC_CUSTOM:
            name = _custom_section_name(payload)
            if keep_name_section and name == "name":
                report["custom_sections_kept"].append(name)
            else:
                report["custom_sections_removed"].append(name)
                continue
        if sec_id == SEC_EXPORT:
            entries = _parse_exports(payload)
            report["exports_before"] = len(entries)
            kept = []
            for name, kind, index in entries:
                defined = index - imported
                is_stub = (
                    kind == KIND_FUNC
                    and 0 <= defined < len(body_sizes)
                    and body_sizes[defined] <= stub_max_bytes
                )
                if is_stub:
                    report["decoy_exports_removed"].append(name)
                else:
                    kept.append((name, kind, index))
            report["exports_after"] = len(kept)
            payload = _build_exports(kept)
        out.append(sec_id)
        out += _write_leb(len(payload)) + payload
    # Structural self-check: the cleaned module must re-parse.
    analyze_wasm(bytes(out))
    report["reparse_ok"] = True
    return bytes(out), report
