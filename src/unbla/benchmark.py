"""Benchmark: synthetic BLA-style fixtures, counter invariants checked.

Each case builds an artifact mimicking a documented BLA shield, runs
the UnBLA counter, and verifies the invariant that matters (real data
preserved, decoy neutralized, output re-parses). This measures counter
correctness on fixtures — not performance against any specific BLA
release.
"""

from __future__ import annotations

import json
import sqlite3
import struct
import tempfile
from pathlib import Path

from . import asar, beam, gguf, js, pcap, safetensors, sqlite_clean, wasm


def _leb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _leb(len(payload)) + payload


def _case_wasm() -> tuple[bool, str]:
    type_sec = _section(1, b"\x01\x60\x00\x00")
    import_sec = _section(2, _leb(1) + _leb(3) + b"env" + _leb(1) + b"f" + b"\x00" + _leb(0))
    func_sec = _section(3, b"\x02\x00\x00")
    exports = (_leb(3) + _leb(4) + b"real" + b"\x00" + _leb(1)
               + _leb(5) + b"decoy" + b"\x00" + _leb(2)
               + _leb(3) + b"imp" + b"\x00" + _leb(0))
    real_body = b"\x00\x01\x41\x2a\x0b"
    stub_body = b"\x00\x0b"
    code = _leb(2) + _leb(len(real_body)) + real_body + _leb(len(stub_body)) + stub_body
    module = (b"\x00asm\x01\x00\x00\x00" + _section(0, _leb(5) + b"decoy" + b"\x00" * 16)
              + type_sec + import_sec + func_sec + _section(7, exports) + _section(10, code))
    cleaned, report = wasm.clean_wasm(module)
    ok = (report["decoy_exports_removed"] == ["decoy"] and report["exports_after"] == 2
          and report["reparse_ok"])
    return ok, f"exports {report['exports_before']}->{report['exports_after']}, imported kept"


def _case_asar() -> tuple[bool, str]:
    tree = {"files": {"app": {"files": {"main.js": {"size": 5, "offset": "0"},
                                         "native.node": {"size": 3, "offset": "5", "unpacked": True}}}}}
    json_bytes = json.dumps(tree).encode()
    padding = 2 * 1024 * 1024
    header_size = 8 + len(json_bytes) + padding
    header = struct.pack("<IIII", 4, header_size, header_size - 8, len(json_bytes))
    data = header + json_bytes + b"\x00" * padding + b"hello"
    files, report = asar.extract_all(data)
    ok = files == {"app/main.js": b"hello"} and report["skipped"]["unpacked"] == ["app/native.node"]
    return ok, f"padding {report['header_padding_bytes']}B ignored, unpacked reported"


def _case_safetensors() -> tuple[bool, str]:
    nested = "leaf"
    for _ in range(40):
        nested = {"level": nested}
    header = {"__metadata__": nested, "w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}
    header_bytes = json.dumps(header).encode()
    data = struct.pack("<Q", len(header_bytes)) + header_bytes + b"\x01" * 8
    out, report = safetensors.flatten_safetensors(data)
    ok = (report["metadata_depth_after"] <= 2 and report["tensor_bytes_preserved"]
          and not report["tensor_validation_problems"])
    return ok, f"depth {report['metadata_depth_before']}->{report['metadata_depth_after']}"


def _gguf_array(value) -> bytes:
    elem_type = gguf.T_ARRAY if value and isinstance(value[0], list) else gguf.T_U32
    out = bytearray(struct.pack("<IQ", elem_type, len(value)))
    for item in value:
        out += _gguf_array(item) if isinstance(item, list) else struct.pack("<I", item)
    return bytes(out)


def _case_gguf() -> tuple[bool, str]:
    nested = [1]
    for _ in range(40):
        nested = [nested]
    kv = gguf._write_string("general.alignment") + struct.pack("<I", gguf.T_U32) + struct.pack("<I", 32)
    kv += gguf._write_string("decoy") + struct.pack("<I", gguf.T_ARRAY) + _gguf_array(nested)
    tensor_info = gguf._write_string("w") + struct.pack("<I", 1) + struct.pack("<Q", 2) + struct.pack("<I", 0) + struct.pack("<Q", 0)
    prefix = b"GGUF" + struct.pack("<IQQ", 3, 1, 2) + kv + tensor_info
    data = prefix + b"\x00" * ((-len(prefix)) % 32) + b"\x02" * 8
    out, report = gguf.flatten_gguf(data)
    _, report2 = gguf.flatten_gguf(out)
    ok = report["values_flattened"] == 1 and report2["values_flattened"] == 0 and out.endswith(b"\x02" * 8)
    return ok, f"depth {report['max_depth_before']} flattened, alignment {report['alignment']} kept"


def _case_sqlite() -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as tmp:
        src, dst = f"{tmp}/in.db", f"{tmp}/out.db"
        conn = sqlite3.connect(src)
        conn.create_function("enclave_unseal_payload", 1, lambda x: "sealed", deterministic=True)
        conn.execute("CREATE TABLE real_data (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        conn.execute("INSERT INTO real_data VALUES (1, 'alpha')")
        conn.execute("CREATE TABLE trapped (id INTEGER, val TEXT, "
                     "evil TEXT GENERATED ALWAYS AS (enclave_unseal_payload(val)) VIRTUAL)")
        conn.execute("INSERT INTO trapped (id, val) VALUES (1, 'x')")
        conn.commit()
        conn.close()
        report = sqlite_clean.clean_sqlite(src, dst)
        ok = (report["trap_columns_dropped"] == {"trapped": ["evil"]}
              and report["destination_quick_check"] == "ok")
        return ok, f"traps dropped, quick_check {report['destination_quick_check']}"


def _case_js() -> tuple[bool, str]:
    source = ("var _0xarr = ['https://api.example.com', 'ipc-main-channel', 'hello'];\n"
               "function _0xdec(i) { return _0xarr[i - 0x0]; }\n"
               "fetch(_0xdec(0x0)); send(_0xdec(0x1));\n")
    out, report = js.inline_string_decoders(source)
    ok = report["calls_inlined"] == 2 and "https://api.example.com" in out and "_0xdec(0x0)" not in out
    return ok, f"{report['calls_inlined']} decoder calls inlined"


def _case_pcap() -> tuple[bool, str]:
    def dns_packet(answers: int) -> bytes:
        dns = struct.pack(">HHHHHH", 1, 0x8180, 1, answers, 0, 0) + b"\x00" * 8
        udp = struct.pack(">HHHH", 53, 12345, 8 + len(dns), 0) + dns
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                         b"\x01\x02\x03\x04", b"\x05\x06\x07\x08") + udp
        return b"\x00" * 12 + struct.pack(">H", 0x0800) + ip

    def record(packet: bytes) -> bytes:
        return struct.pack("<IIII", 0, 0, len(packet), len(packet)) + packet

    header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    data = header + record(dns_packet(2)) + record(dns_packet(4076))
    _, report = pcap.filter_pcap(data)
    ok = report["flood_packets_dropped"] == 1 and report["packets_after"] == 1
    return ok, f"{report['flood_packets_dropped']} flood packet dropped"


def _case_beam() -> tuple[bool, str]:
    def chunk(cid: bytes, payload: bytes) -> bytes:
        return cid + struct.pack(">I", len(payload)) + payload + b"\x00" * ((-len(payload)) % 4)

    atoms = struct.pack(">I", 2) + b"\x04mod1" + b"\x03run"
    body = b"BEAM" + chunk(b"AtU8", atoms) + chunk(b"Zzz9", b"decoy!") + chunk(b"Code", b"\x00" * 8)
    data = b"FOR1" + struct.pack(">I", len(body)) + body
    _, report = beam.clean_beam(data)
    ok = report["decoy_chunks_removed"] == ["Zzz9"] and report["module"] == "mod1"
    return ok, f"module {report['module']}, decoy chunk dropped"


def _case_js_decoders() -> tuple[bool, str]:
    def esc(data: bytes) -> str:
        return "".join(f"\\x{b:02x}" for b in data)

    enc = esc(bytes(b ^ 0x42 for b in b"secret-token"))
    source = ("function d(s){var o='';for(var i=0;i<s.length;i++)"
              "{o+=String.fromCharCode(s.charCodeAt(i)^0x42);}return o;}\n"
              f"a(d('{enc}'));\n")
    out, report = js.evaluate_decoders(source)
    ok = report["calls_decoded"] == 1 and '"secret-token"' in out
    return ok, f"{report['calls_decoded']} XOR decoder call statically evaluated"


def _case_wasm_strings() -> tuple[bool, str]:
    secret = bytes(b ^ 0x42 for b in b"https://api.example.com/secret")
    segment = secret + b"\x00" + b"plain-string-here"
    data_payload = _leb(1) + _leb(0) + b"\x41\x00\x0b" + _leb(len(segment)) + segment
    module = b"\x00asm\x01\x00\x00\x00" + _section(11, data_payload)
    result = wasm.extract_data_strings(module)
    ok = (any("https://api.example.com/secret" in c["text"] for c in result["xor_candidates"])
          and "plain-string-here" in result["plain_strings"])
    return ok, "XOR data-segment string recovered"


def _case_sealgraph() -> tuple[bool, str]:
    import hashlib

    from . import sealgraph

    with tempfile.TemporaryDirectory() as tmp:
        wasm_bytes = b"\x00asm fake module bytes"
        digest = hashlib.sha256(wasm_bytes).hexdigest()
        Path(tmp, "app.js").write_text(f"const seal = '{digest}';")
        Path(tmp, "core.wasm").write_bytes(wasm_bytes)
        report = sealgraph.seal_graph(tmp)
    ok = report["entangled"] and report["seal_edges"][0]["matches"] == "core.wasm"
    return ok, "sibling seal edge mapped"


def _rc4(data: bytes, key: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    a = j = 0
    out = bytearray()
    for byte in data:
        a = (a + 1) % 256
        j = (j + S[a]) % 256
        S[a], S[j] = S[j], S[a]
        out.append(byte ^ S[(S[a] + S[j]) % 256])
    return bytes(out)


def _case_js_interp() -> tuple[bool, str]:
    enc = list(_rc4(b"hello-secret", b"key"))
    source = (
        "function rc4(data, key){ var S=[]; for(var i=0;i<256;i++){S[i]=i;} var j=0;"
        " for(var i=0;i<256;i++){ j=(j+S[i]+key.charCodeAt(i%key.length))%256;"
        " var t=S[i]; S[i]=S[j]; S[j]=t; } var a=0; j=0; var out='';"
        " for(var n=0;n<data.length;n++){ a=(a+1)%256; j=(j+S[a])%256;"
        " var t2=S[a]; S[a]=S[j]; S[j]=t2; var K=S[(S[a]+S[j])%256];"
        " out+=String.fromCharCode(data[n]^K); } return out; }\n"
        f"x(rc4({enc}, 'key'));\n"
    )
    out, report = js.evaluate_with_interpreter(source)
    ok = report["calls_decoded"] == 1 and '"hello-secret"' in out
    return ok, "RC4 decoder evaluated by mini-interpreter"


def _case_wasm_dynamic() -> tuple[bool, str]:
    import shutil

    from . import dynamic

    if not shutil.which("node"):
        return False, "node unavailable"
    plaintext = b"https://api.example.com/secret"
    enc = bytes(b ^ 0x42 for b in plaintext)

    def name(text: str) -> bytes:
        raw = text.encode()
        return _leb(len(raw)) + raw

    types = _section(1, _leb(1) + b"\x60\x00\x00")
    funcs = _section(3, _leb(1) + _leb(0))
    mem = _section(5, _leb(1) + b"\x00\x01")
    exports = _section(7, _leb(2) + name("memory") + b"\x02\x00" + name("decode") + b"\x00\x00")
    body = (_leb(1) + _leb(1) + b"\x7f"
            + b"\x02\x40\x03\x40\x20\x00\x41" + _leb(len(enc))
            + b"\x4f\x0d\x01\x20\x00\x20\x00\x2d\x00\x00\x41\xc2\x00\x73\x3a\x00\x00"
            + b"\x20\x00\x41\x01\x6a\x21\x00\x0c\x00\x0b\x0b\x0b")
    code = _section(10, _leb(1) + _leb(len(body)) + body)
    data = _section(11, _leb(1) + _leb(0) + b"\x41\x00\x0b" + _leb(len(enc)) + enc)
    module = b"\x00asm\x01\x00\x00\x00" + types + funcs + mem + exports + code + data
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp, "mod.wasm")
        target.write_bytes(module)
        result = dynamic.trace_wasm(str(target))
    ok = result.get("available") and any("https://api.example.com/secret" in s
                                         for s in result.get("after", []))
    return bool(ok), "WASM self-decoding string recovered dynamically"


def _case_js_dynamic() -> tuple[bool, str]:
    import shutil

    from . import dynamic

    if not shutil.which("node"):
        return False, "node unavailable"
    key = len("Mozilla/5.0 UnBLA")
    enc = "".join(f"\\x{b ^ key:02x}" for b in b"token-42")
    source = ("var k=navigator.userAgent.length; var s='" + enc + "'; var o='';"
              "for(var i=0;i<s.length;i++){o+=String.fromCharCode(s.charCodeAt(i)^k);}"
              "fetch('https://api.example.com/' + o);\n")
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp, "bundle.js")
        target.write_text(source)
        result = dynamic.trace_js(str(target))
    ok = result.get("available") and any("token-42" in url for url in result.get("fetch", []))
    return bool(ok), "environment-derived key recovered dynamically"


def _case_tokenopt() -> tuple[bool, str]:
    from . import tokenopt

    decoy = "lorem ipsum decoy filler text\n" * 200
    inputs = [
        ("notes.txt", decoy + "secret-token found in decoder output\n"),
        ("copy.txt", decoy + "secret-token found in decoder output\n"),
        ("report.json", json.dumps({"format": "wasm", "indicators": ["stub_exports"],
                                     "exports": list(range(50))})),
    ]
    packed, report = tokenopt.pack_context(inputs, budget=300)
    ok = (report["packed_tokens"] <= 300 and report["reduction_pct"] > 50
          and "secret-token" in packed)
    return ok, f"context packed {report['reduction_pct']}% smaller, key fact kept"


CASES = {
    "wasm": _case_wasm,
    "asar": _case_asar,
    "safetensors": _case_safetensors,
    "gguf": _case_gguf,
    "sqlite": _case_sqlite,
    "js": _case_js,
    "js_decoders": _case_js_decoders,
    "js_interp": _case_js_interp,
    "wasm_strings": _case_wasm_strings,
    "wasm_dynamic": _case_wasm_dynamic,
    "js_dynamic": _case_js_dynamic,
    "sealgraph": _case_sealgraph,
    "tokenopt": _case_tokenopt,
    "pcap": _case_pcap,
    "beam": _case_beam,
}


def run_benchmark() -> dict:
    results = {}
    for name, case in CASES.items():
        try:
            ok, detail = case()
        except Exception as exc:  # benchmark reports failures, never hides them
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        results[name] = {"pass": ok, "detail": detail}
    passed = sum(1 for r in results.values() if r["pass"])
    return {"passed": passed, "total": len(results), "results": results}
