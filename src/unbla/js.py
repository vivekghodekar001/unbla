"""JavaScript counters: deobfuscation without executing untrusted code.

BLA's JS shield encrypts strings (AST-span XOR), plants shadow state
machines behind opaque predicates, and ships VLQ honey source maps.
Static counters implemented here:

- string extraction with escape handling, base64/hex decoding, and
  URL/IPC-channel discovery;
- string-array decoder inlining: finds `var _0x.. = ['a','b']` tables
  plus decoder functions returning `table[i - offset]`, and replaces
  decoder call sites with the literal strings (classic obfuscator.io
  pattern, which BLA-style weaving also produces);
- XOR candidate decoding: numeric arrays XORed with keys that appear
  in `^ key` expressions nearby;
- literal-condition dead-branch removal;
- source-map validation by actually decoding VLQ mappings and checking
  generated positions against the code's line/column bounds.
"""

from __future__ import annotations

import base64
import binascii
import json
import re

_STRING_RE = re.compile(r"""(['"])((?:\\.|(?!\1).)*?)\1""", re.DOTALL)
_URL_RE = re.compile(r"https?://[^\s'\"`]+")
_IPC_RE = re.compile(r"\b[a-z][a-z0-9]*(?:[-_:][a-z0-9]+){1,}\b")
_DEAD_IF_RE = re.compile(r"if\s*\(\s*(false|0)\s*\)\s*\{[^{}]*\}")
_OPAQUE_RE = re.compile(r"%\s*7\b")
_ARRAY_RE = re.compile(r"(?:var|let|const)\s+(\w+)\s*=\s*\[([^\]]*)\]")
_DECODER_RE = re.compile(
    r"function\s+(\w+)\s*\(\s*(\w+)\s*\)\s*\{\s*return\s+(\w+)\s*\[\s*\2\s*(?:-\s*(0x[0-9a-fA-F]+|\d+))?\s*\]\s*;?\s*\}")
_NUM_ARRAY_RE = re.compile(r"\[((?:\s*(?:0x[0-9a-fA-F]+|\d+)\s*,?)+)\]")
_XOR_KEY_RE = re.compile(r"\^\s*(0x[0-9a-fA-F]+|\d+)")


def _unescape(raw: str) -> str:
    try:
        return bytes(raw, "utf-8").decode("unicode_escape")
    except (UnicodeDecodeError, ValueError):
        return raw


def extract_strings(source: str) -> dict:
    literals = [_unescape(m.group(2)) for m in _STRING_RE.finditer(source)]
    decoded = []
    for lit in literals:
        if len(lit) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=]+", lit):
            try:
                text = base64.b64decode(lit, validate=True).decode("utf-8")
                if text.isprintable():
                    decoded.append(text)
            except (binascii.Error, UnicodeDecodeError):
                pass
        if len(lit) >= 8 and re.fullmatch(r"[0-9a-fA-F]+", lit) and len(lit) % 2 == 0:
            try:
                text = bytes.fromhex(lit).decode("utf-8")
                if text.isprintable():
                    decoded.append(text)
            except UnicodeDecodeError:
                pass
    return {
        "string_literals": literals,
        "decoded_candidates": decoded,
        "urls": sorted(set(_URL_RE.findall(source))),
        "channel_shaped": sorted({s for s in literals if _IPC_RE.fullmatch(s)}),
    }


def inline_string_decoders(source: str) -> tuple[str, dict]:
    """Replace decoder calls like _0xabc(0x3) with the literal string."""
    tables: dict[str, list[str]] = {}
    for match in _ARRAY_RE.finditer(source):
        items = [_unescape(m.group(2)) for m in _STRING_RE.finditer(match.group(2))]
        raw_items = [s.strip() for s in match.group(2).split(",") if s.strip()]
        if items and len(items) == len(raw_items):
            tables[match.group(1)] = items

    decoders: dict[str, tuple[list[str], int]] = {}
    for match in _DECODER_RE.finditer(source):
        func_name, _param, table_name, offset_raw = match.groups()
        if table_name in tables:
            offset = int(offset_raw, 0) if offset_raw else 0
            decoders[func_name] = (tables[table_name], offset)

    replaced = 0
    out = source
    for func_name, (table, offset) in decoders.items():
        call_re = re.compile(rf"\b{re.escape(func_name)}\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)")

        def substitute(m: re.Match, table=table, offset=offset) -> str:
            nonlocal replaced
            index = int(m.group(1), 0) - offset
            if 0 <= index < len(table):
                replaced += 1
                return json.dumps(table[index])
            return m.group(0)

        out = call_re.sub(substitute, out)
    report = {"string_tables_found": len(tables), "decoders_found": len(decoders),
              "calls_inlined": replaced}
    return out, report


def xor_candidates(source: str) -> list[dict]:
    keys = sorted({int(k, 0) for k in _XOR_KEY_RE.findall(source)})
    candidates = []
    for match in _NUM_ARRAY_RE.finditer(source):
        numbers = [int(n.strip(), 0) for n in match.group(1).split(",") if n.strip()]
        if len(numbers) < 4 or any(n > 0xFFFF for n in numbers):
            continue
        for key in keys:
            try:
                text = bytes((n ^ key) & 0xFF for n in numbers).decode("utf-8")
            except UnicodeDecodeError:
                continue
            if text.isprintable() and len(text) >= 4:
                candidates.append({"key": key, "text": text})
    return candidates


_FUNC_DEF_RE = re.compile(r"function\s+(\w+)\s*\(([^)]*)\)\s*\{")
_FUNC_ASSIGN_RE = re.compile(r"(?:var|let|const)?\s*(\w+)\s*=\s*function\s*\(([^)]*)\)\s*\{")
_STR_LIT = r"(?:'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\")"
_CONST_KEY_RE = re.compile(r"\^\s*(0x[0-9a-fA-F]+|\d+)")
_CYCLIC_KEY_RE = re.compile(r"(\w+)\.charCodeAt\s*\([^)]*%\s*\w+\.length\s*\)")


def _extract_functions(source: str):
    funcs = []
    for pattern in (_FUNC_DEF_RE, _FUNC_ASSIGN_RE):
        for match in pattern.finditer(source):
            name, params_raw = match.group(1), match.group(2)
            params = []
            for part in params_raw.split(","):
                part = part.strip()
                if not part:
                    continue
                if "=" in part:
                    pname, default = part.split("=", 1)
                    params.append((pname.strip(), default.strip()))
                else:
                    params.append((part, None))
            start = match.end() - 1
            depth = 0
            in_str = None
            esc = False
            i = start
            while i < len(source):
                ch = source[i]
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == in_str:
                        in_str = None
                else:
                    if ch in "'\"`":
                        in_str = ch
                    elif ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            break
                i += 1
            funcs.append((name, params, source[start + 1:i]))
    return funcs


def _unquote(literal: str) -> str:
    return _unescape(literal[1:-1])


def _printable(text: str) -> bool:
    return bool(text) and all(ch.isprintable() or ch in "\t\n\r" for ch in text)


def _xor_bytes(data: bytes, key: int) -> str | None:
    try:
        text = bytes(b ^ key for b in data).decode("utf-8")
    except UnicodeDecodeError:
        text = bytes(b ^ key for b in data).decode("latin1")
    return text if _printable(text) else None


def _classify_decoder(body: str):
    if ".split(" in body and ".reverse()" in body and ".join(" in body:
        return ("reverse", None)
    cyclic = _CYCLIC_KEY_RE.search(body)
    if cyclic and "String.fromCharCode" in body and "^" in body:
        return ("xor_cyclic", cyclic.group(1))
    const_key = _CONST_KEY_RE.search(body)
    if "atob(" in body and const_key:
        return ("atob_xor", int(const_key.group(1), 0))
    if "String.fromCharCode" in body and const_key and ("charCodeAt" in body or ".map(" in body or "[" in body):
        return ("xor_const", int(const_key.group(1), 0))
    return None


def evaluate_decoders(source: str) -> tuple[str, dict]:
    """Statically evaluate common string-decoder functions at call sites.

    Handles XOR-constant loops, cyclic-key XOR, atob+XOR, reverse, and
    numeric-array XOR decoders — without executing untrusted code.
    """
    decoders = {}
    for name, params, body in _extract_functions(source):
        classified = _classify_decoder(body)
        if classified:
            decoders[name] = (params, classified)

    replaced = 0
    out = source
    for name, (params, (kind, key_info)) in decoders.items():
        call_re = re.compile(
            rf"\b{re.escape(name)}\s*\(\s*({_STR_LIT}|\[[^\]]*\])\s*(?:,\s*({_STR_LIT}|0x[0-9a-fA-F]+|\d+))?\s*\)")

        def substitute(m: re.Match, kind=kind, key_info=key_info, params=params) -> str:
            nonlocal replaced
            arg1, arg2 = m.group(1), m.group(2)
            decoded = None
            if kind == "reverse" and arg1[:1] in "'\"":
                decoded = _unquote(arg1)[::-1]
            elif kind == "xor_const" and arg1[:1] in "'\"":
                decoded = _xor_bytes(_unquote(arg1).encode("latin1", "ignore"), key_info)
            elif kind == "xor_const" and arg1.startswith("["):
                numbers = [int(n.strip(), 0) for n in arg1[1:-1].split(",") if n.strip()]
                decoded = _xor_bytes(bytes(n & 0xFF for n in numbers), key_info)
            elif kind == "atob_xor" and arg1[:1] in "'\"":
                try:
                    decoded = _xor_bytes(base64.b64decode(_unquote(arg1)), key_info)
                except (binascii.Error, ValueError):
                    decoded = None
            elif kind == "xor_cyclic" and arg1[:1] in "'\"":
                key_text = None
                if arg2 and arg2[:1] in "'\"":
                    key_text = _unquote(arg2)
                else:
                    for pname, default in params:
                        if pname == key_info and default and default[:1] in "'\"":
                            key_text = _unquote(default)
                if key_text:
                    data = _unquote(arg1).encode("latin1", "ignore")
                    key_bytes = key_text.encode("latin1", "ignore")
                    raw = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data))
                    try:
                        text = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        text = raw.decode("latin1")
                    decoded = text if _printable(text) else None
            if decoded is not None and _printable(decoded):
                replaced += 1
                return json.dumps(decoded)
            return m.group(0)

        out = call_re.sub(substitute, out)
    report = {"decoders_evaluated": {name: kind for name, (_, (kind, _)) in decoders.items()},
              "calls_decoded": replaced}
    return out, report


_FUNC_NAME_RE = re.compile(
    r"function\s+(\w+)\s*\(|(?:var|let|const)\s+(\w+)\s*=\s*(?:function|\()")
_PROFILES = [
    {},
    {"user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36"},
    {"user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)", "random": 0.25,
     "now": 1_800_000_000_000},
]


def evaluate_with_interpreter(source: str) -> tuple[str, dict]:
    """Evaluate decoder calls with the safe JS mini-interpreter.

    Covers arbitrary decoder logic in the supported subset (custom
    loops, RC4-style ciphers, environment-derived keys via controlled
    profiles) without executing untrusted code on the host.
    """
    from . import jsinterp

    names = sorted({a or b for a, b in _FUNC_NAME_RE.findall(source) if a or b})
    report = {"functions_tried": names, "calls_decoded": 0, "profiles_tried": len(_PROFILES)}
    if not names:
        return source, report

    interpreters = []
    for profile in _PROFILES:
        try:
            interpreters.append(jsinterp.evaluate_program(source, profile=profile))
        except Exception:
            interpreters.append(None)
    if all(i is None for i in interpreters):
        report["error"] = "interpreter could not run program"
        return source, report

    out = source
    for name in names:
        call_re = re.compile(
            rf"\b{re.escape(name)}\s*\(\s*({_STR_LIT}|0x[0-9a-fA-F]+|\d+|\[[^\]]*\])"
            rf"\s*(?:,\s*({_STR_LIT}|0x[0-9a-fA-F]+|\d+|\[[^\]]*\]))?\s*\)")

        def substitute(m: re.Match, name=name) -> str:
            arg_texts = [g for g in m.groups() if g is not None]
            for interp in interpreters:
                if interp is None:
                    continue
                try:
                    args = [jsinterp.parse_expression_value(t, interp) for t in arg_texts]
                    result = jsinterp.call_function(interp, name, args)
                except Exception:
                    continue
                if isinstance(result, str) and _printable(result):
                    report["calls_decoded"] += 1
                    return json.dumps(result)
            return m.group(0)

        out = call_re.sub(substitute, out)
    return out, report


def strip_dead_branches(source: str) -> tuple[str, dict]:
    cleaned, removed = _DEAD_IF_RE.subn("", source)
    report = {"dead_branches_removed": removed,
              "opaque_predicate_hits": len(_OPAQUE_RE.findall(source))}
    return cleaned, report


_B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _decode_vlq(segment: str) -> list[int]:
    values = []
    shift = 0
    current = 0
    for char in segment:
        digit = _B64_CHARS.index(char)
        current |= (digit & 31) << shift
        if digit & 32:
            shift += 5
            continue
        sign = current & 1
        value = current >> 1
        values.append(-value if sign else value)
        current = 0
        shift = 0
    return values


def check_source_map(source: str, map_text: str | None = None) -> dict:
    """Decode VLQ mappings and check positions against the code bounds."""
    if map_text is None:
        match = re.search(r"sourceMappingURL=data:application/json;base64,([A-Za-z0-9+/=]+)", source)
        if not match:
            return {"has_map": False}
        map_text = base64.b64decode(match.group(1)).decode("utf-8", "replace")
    try:
        smap = json.loads(map_text)
    except json.JSONDecodeError:
        return {"has_map": True, "valid_json": False, "honey_suspected": True}

    code_lines = source.split("\n")
    mapping_lines = smap.get("mappings", "").split(";") if smap.get("mappings") else []
    segments = 0
    out_of_bounds = 0
    gen_line = 0
    for line_text in mapping_lines:
        if line_text:
            for segment in line_text.split(","):
                if not segment:
                    continue
                try:
                    fields = _decode_vlq(segment)
                except ValueError:
                    out_of_bounds += 1
                    continue
                segments += 1
                if fields and gen_line < len(code_lines):
                    if fields[0] > len(code_lines[gen_line]) + 1000:
                        out_of_bounds += 1
        gen_line += 1
    line_mismatch = abs(len(mapping_lines) - len(code_lines)) > max(5, len(code_lines) // 2)
    honey = line_mismatch or (segments > 0 and out_of_bounds / segments > 0.2)
    return {"has_map": True, "valid_json": True, "mapping_lines": len(mapping_lines),
            "code_lines": len(code_lines), "segments": segments,
            "out_of_bounds_segments": out_of_bounds, "honey_suspected": honey,
            "sources": smap.get("sources", [])}
