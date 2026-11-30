"""Synthetic-fixture tests: each fixture mimics a documented BLA shield."""

import json
import sqlite3
import struct

import pytest

from unbla import asar, beam, benchmark, gguf, inspect as inspect_mod, js, pcap, safetensors, sqlite_clean, wasm
from unbla.budgets import RAISED_BUDGETS, preset_json


def leb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + leb(len(payload)) + payload


def gguf_array(value) -> bytes:
    elem_type = gguf.T_ARRAY if value and isinstance(value[0], list) else gguf.T_U32
    out = bytearray(struct.pack("<IQ", elem_type, len(value)))
    for item in value:
        out += gguf_array(item) if isinstance(item, list) else struct.pack("<I", item)
    return bytes(out)


def test_budgets_preset():
    data = json.loads(preset_json())
    assert data["budgets"]["asar.max_header_bytes"] == 256 * 1024 * 1024
    assert RAISED_BUDGETS["max_chunks"] > 64


def test_wasm_strips_custom_and_decoy_exports_with_imports():
    type_sec = section(1, b"\x01\x60\x00\x00")
    import_sec = section(2, leb(1) + leb(3) + b"env" + leb(1) + b"f" + b"\x00" + leb(0))
    func_sec = section(3, b"\x02\x00\x00")
    exports = (leb(3) + leb(4) + b"real" + b"\x00" + leb(1)
               + leb(5) + b"decoy" + b"\x00" + leb(2)
               + leb(3) + b"imp" + b"\x00" + leb(0))
    real_body = b"\x00\x01\x41\x2a\x0b"
    stub_body = b"\x00\x0b"
    code = leb(2) + leb(len(real_body)) + real_body + leb(len(stub_body)) + stub_body
    name_sec = section(0, leb(4) + b"name" + b"\x00")
    decoy_sec = section(0, leb(5) + b"decoy" + b"\x00" * 32)
    module = (b"\x00asm\x01\x00\x00\x00" + decoy_sec + type_sec + import_sec
              + func_sec + section(7, exports) + section(10, code) + name_sec)

    cleaned, report = wasm.clean_wasm(module)
    assert report["custom_sections_removed"] == ["decoy"]
    assert report["custom_sections_kept"] == ["name"]
    assert report["decoy_exports_removed"] == ["decoy"]
    assert report["exports_after"] == 2  # real + imported function kept
    assert report["imported_functions"] == 1
    assert report["reparse_ok"] is True
    analysis = wasm.analyze_wasm(cleaned)
    assert analysis["stub_exports"] == []


def test_wasm_rejects_truncated_section():
    with pytest.raises(wasm.WasmError):
        wasm.clean_wasm(b"\x00asm\x01\x00\x00\x00\x01\xff\xff\x03\x00")


def test_asar_extracts_despite_padding_and_reports_unpacked(tmp_path):
    tree = {"files": {"app": {"files": {
        "main.js": {"size": 5, "offset": "0"},
        "native.node": {"size": 3, "offset": "5", "unpacked": True},
        "bad.bin": {"size": 999, "offset": "0"},
    }}}}
    json_bytes = json.dumps(tree).encode()
    padding = 4096
    header_size = 8 + len(json_bytes) + padding
    header = struct.pack("<IIII", 4, header_size, header_size - 8, len(json_bytes))
    data = header + json_bytes + b"\x00" * padding + b"hello"

    files, report = asar.extract_all(data)
    assert files == {"app/main.js": b"hello"}
    assert report["skipped"]["unpacked"] == ["app/native.node"]
    assert report["skipped"]["invalid"] == ["app/bad.bin"]
    assert report["header_padding_bytes"] == padding

    written = asar.write_extracted(files, tmp_path)
    assert written == ["app/main.js"]
    assert (tmp_path / "app" / "main.js").read_bytes() == b"hello"
    with pytest.raises(asar.AsarError):
        asar.write_extracted({"../evil.txt": b"x"}, tmp_path)


def test_safetensors_flattens_and_validates():
    nested = "leaf"
    for _ in range(40):
        nested = {"level": nested}
    header = {"__metadata__": nested,
              "w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
              "broken": {"dtype": "F32", "shape": [10], "data_offsets": [0, 8]}}
    header_bytes = json.dumps(header).encode()
    data = struct.pack("<Q", len(header_bytes)) + header_bytes + b"\x00" * 8

    out, report = safetensors.flatten_safetensors(data)
    assert report["metadata_depth_before"] >= 40
    assert report["metadata_depth_after"] <= 2
    assert report["tensor_bytes_preserved"] is True
    assert any("broken" in p for p in report["tensor_validation_problems"])


def test_gguf_flattens_and_preserves_alignment():
    nested = [1]
    for _ in range(40):
        nested = [nested]
    kv = gguf._write_string("general.alignment") + struct.pack("<I", gguf.T_U32) + struct.pack("<I", 32)
    kv += gguf._write_string("decoy") + struct.pack("<I", gguf.T_ARRAY) + gguf_array(nested)
    tensor_info = (gguf._write_string("w") + struct.pack("<I", 1) + struct.pack("<Q", 2)
                   + struct.pack("<I", 0) + struct.pack("<Q", 0))
    prefix = b"GGUF" + struct.pack("<IQQ", 3, 1, 2) + kv + tensor_info
    data = prefix + b"\x00" * ((-len(prefix)) % 32) + b"\x02" * 8

    out, report = gguf.flatten_gguf(data)
    assert report["max_depth_before"] >= 40
    assert report["values_flattened"] == 1
    assert report["data_start_after"] % 32 == 0
    assert out.endswith(b"\x02" * 8)
    _, report2 = gguf.flatten_gguf(out)
    assert report2["values_flattened"] == 0


def test_sqlite_drops_traps_and_preserves_schema(tmp_path):
    src = tmp_path / "in.db"
    dst = tmp_path / "out.db"
    conn = sqlite3.connect(src)
    conn.create_function("enclave_unseal_payload", 1, lambda x: "sealed", deterministic=True)
    conn.execute("CREATE TABLE real_data (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
    conn.execute("INSERT INTO real_data VALUES (1, 'alpha'), (2, 'beta')")
    conn.execute(
        "CREATE TABLE trapped (id INTEGER, val TEXT, "
        "evil TEXT GENERATED ALWAYS AS (enclave_unseal_payload(val)) VIRTUAL, "
        "shout TEXT GENERATED ALWAYS AS (upper(val)) VIRTUAL)"
    )
    conn.execute("INSERT INTO trapped (id, val) VALUES (1, 'x')")
    conn.commit()
    conn.close()

    report = sqlite_clean.clean_sqlite(str(src), str(dst))
    assert report["trap_columns_dropped"] == {"trapped": ["evil"]}
    assert report["generated_columns_dropped"] == {"trapped": ["shout"]}
    assert report["destination_quick_check"] == "ok"
    check = sqlite3.connect(dst)
    assert check.execute("SELECT name FROM real_data ORDER BY id").fetchall() == [("alpha",), ("beta",)]
    assert check.execute("SELECT val FROM trapped").fetchall() == [("x",)]
    pk = [r for r in check.execute("PRAGMA table_info(real_data)") if r[1] == "id"][0]
    assert pk[5] == 1  # primary key preserved
    check.close()


def test_js_decoder_inlining_and_strings():
    source = ("var _0xarr = ['https://api.example.com/v1', 'ipc-main-channel', 'aGVsbG8td29ybGQ='];\n"
               "function _0xdec(i) { return _0xarr[i - 0x0]; }\n"
               "fetch(_0xdec(0x0)); send(_0xdec(0x1));\n"
               "if (false) { decoy(); }\n")
    out, report = js.inline_string_decoders(source)
    assert report["decoders_found"] == 1
    assert report["calls_inlined"] == 2
    assert '"https://api.example.com/v1"' in out
    assert "_0xdec(0x0)" not in out

    strings = js.extract_strings(out)
    assert "https://api.example.com/v1" in strings["urls"]
    assert "hello-world" in strings["decoded_candidates"]

    cleaned, dead = js.strip_dead_branches(out)
    assert dead["dead_branches_removed"] == 1
    assert "decoy" not in cleaned


def test_js_xor_candidates():
    plain = b"secret-token"
    encoded = [b ^ 0x42 for b in plain]
    source = f"var data = {encoded}; var out = data.map(c => c ^ 0x42);"
    candidates = js.xor_candidates(source)
    assert {"key": 0x42, "text": "secret-token"} in candidates


def test_js_honey_source_map_vlq():
    source = "line1\nline2\n"
    honey = json.dumps({"version": 3, "sources": ["fake.ts"], "mappings": "AAAA;" * 200})
    result = js.check_source_map(source, honey)
    assert result["honey_suspected"] is True
    assert result["segments"] == 200


def _dns_packet(answers: int) -> bytes:
    dns = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, answers, 0, 0) + b"\x00" * 8
    udp = struct.pack(">HHHH", 53, 12345, 8 + len(dns), 0) + dns
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     b"\x01\x02\x03\x04", b"\x05\x06\x07\x08") + udp
    return b"\x00" * 12 + struct.pack(">H", 0x0800) + ip


def test_pcap_drops_dns_flood():
    def record(packet: bytes) -> bytes:
        return struct.pack("<IIII", 0, 0, len(packet), len(packet)) + packet

    header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    data = header + record(_dns_packet(2)) + record(_dns_packet(4076))
    out, report = pcap.filter_pcap(data)
    assert report["packets_before"] == 2
    assert report["flood_packets_dropped"] == 1
    assert report["packets_after"] == 1
    assert len(out) < len(data)


def test_pcapng_drops_dns_flood():
    def block(block_type: int, body: bytes) -> bytes:
        total = 12 + len(body) + ((-len(body)) % 4)
        return struct.pack("<II", block_type, total) + body + b"\x00" * ((-len(body)) % 4) + struct.pack("<I", total)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(0x00000001, struct.pack("<HHI", 1, 0, 65535))

    def epb(packet: bytes) -> bytes:
        body = struct.pack("<IIIII", 0, 0, 0, len(packet), len(packet)) + packet
        return block(0x00000006, body)

    data = shb + idb + epb(_dns_packet(1)) + epb(_dns_packet(4076))
    _, report = pcap.filter_pcap(data)
    assert report["format"] == "pcapng"
    assert report["flood_packets_dropped"] == 1
    assert report["packets_after"] == 1


def test_beam_drops_decoy_chunks_and_reads_atoms():
    def chunk(cid: bytes, payload: bytes) -> bytes:
        return cid + struct.pack(">I", len(payload)) + payload + b"\x00" * ((-len(payload)) % 4)

    atoms = struct.pack(">I", 2) + b"\x04mod1" + b"\x03run"
    body = b"BEAM" + chunk(b"AtU8", atoms) + chunk(b"Zzz9", b"decoy!") + chunk(b"Code", b"\x00" * 8)
    data = b"FOR1" + struct.pack(">I", len(body)) + body

    out, report = beam.clean_beam(data)
    assert report["chunks_before"] == 3
    assert report["chunks_after"] == 2
    assert report["decoy_chunks_removed"] == ["Zzz9"]
    assert report["module"] == "mod1"
    assert b"Zzz9" not in out


def test_inspect_detects_wasm_indicators(tmp_path):
    module = (b"\x00asm\x01\x00\x00\x00" + section(0, leb(5) + b"decoy" + b"\x00" * 8)
              + section(1, b"\x01\x60\x00\x00"))
    path = tmp_path / "app.wasm"
    path.write_bytes(module)
    report = inspect_mod.inspect_file(str(path))
    assert report["format"] == "wasm"
    assert report["counter"] == "unbla wasm"
    assert any("custom sections" in item for item in report["bla_indicators"])


def test_js_evaluate_decoders():
    import base64 as b64

    def esc(data: bytes) -> str:
        return "".join(f"\\x{b:02x}" for b in data)

    xor_enc = esc(bytes(b ^ 0x42 for b in b"secret-token"))
    cyclic_enc = esc(bytes(b ^ b"key"[i % 3] for i, b in enumerate(b"hello-world")))
    atob_enc = b64.b64encode(bytes(b ^ 0x24 for b in b"token-123")).decode()
    num_enc = [b ^ 0x13 for b in b"hi-there"]
    source = (
        "function d(s){var o='';for(var i=0;i<s.length;i++){o+=String.fromCharCode(s.charCodeAt(i)^0x42);}return o;}\n"
        "function d2(s,k='key'){var o='';for(var i=0;i<s.length;i++){o+=String.fromCharCode(s.charCodeAt(i)^k.charCodeAt(i%k.length));}return o;}\n"
        "function d3(s){return atob(s).split('').map(c=>String.fromCharCode(c.charCodeAt(0)^0x24)).join('');}\n"
        "function d4(s){return s.split('').reverse().join('');}\n"
        "function d5(a){return a.map(c=>String.fromCharCode(c^0x13)).join('');}\n"
        f"a(d('{xor_enc}')); b(d2('{cyclic_enc}')); c(d3('{atob_enc}')); e(d4('cba')); f(d5({num_enc}));\n"
    )
    out, report = js.evaluate_decoders(source)
    assert report["calls_decoded"] == 5, report
    for expected in ('"secret-token"', '"hello-world"', '"token-123"', '"abc"', '"hi-there"'):
        assert expected in out


def test_wasm_data_strings_xor():
    secret = bytes(b ^ 0x42 for b in b"https://api.example.com/secret")
    segment = secret + b"\x00" + b"plain-string-here"
    data_payload = leb(1) + leb(0) + b"\x41\x00\x0b" + leb(len(segment)) + segment
    module = b"\x00asm\x01\x00\x00\x00" + section(11, data_payload)
    result = wasm.extract_data_strings(module)
    assert "plain-string-here" in result["plain_strings"]
    assert any("https://api.example.com/secret" in c["text"] for c in result["xor_candidates"])


def test_asar_integrity_verification():
    import hashlib

    content = b"hello"
    tree = {"files": {"main.js": {"size": len(content), "offset": "0",
                                   "integrity": {"algorithm": "SHA256",
                                                  "hash": hashlib.sha256(content).hexdigest()}},
                      "bad.js": {"size": len(content), "offset": "0",
                                  "integrity": {"algorithm": "SHA256", "hash": "0" * 64}}}}
    json_bytes = json.dumps(tree).encode()
    header_size = 8 + len(json_bytes)
    header = struct.pack("<IIII", 4, header_size, header_size - 8, len(json_bytes))
    data = header + json_bytes + content
    _, report = asar.extract_all(data)
    assert report["integrity"]["verified"] == ["main.js"]
    assert report["integrity"]["mismatched"] == ["bad.js"]


def test_sealgraph_maps_sibling_digests(tmp_path):
    import hashlib

    from unbla import sealgraph

    wasm_bytes = b"\x00asm fake module bytes"
    digest = hashlib.sha256(wasm_bytes).hexdigest()
    (tmp_path / "app.js").write_text(f"const seal = '{digest}';")
    (tmp_path / "core.wasm").write_bytes(wasm_bytes)
    (tmp_path / "notes.txt").write_text("external ref " + "a" * 64)
    report = sealgraph.seal_graph(str(tmp_path))
    assert report["entangled"] is True
    assert report["seal_edges"] == [{"referenced_in": "app.js", "digest": digest, "matches": "core.wasm"}]
    assert report["unmatched_digests"] == [{"referenced_in": "notes.txt", "digest": "a" * 64}]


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


def test_js_interpreter_rc4_decoder():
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
    assert report["calls_decoded"] == 1
    assert '"hello-secret"' in out


def test_js_interpreter_environment_derived_key():
    key = len("Mozilla/5.0 UnBLA")
    enc = "".join(f"\\x{b ^ key:02x}" for b in b"env-secret")
    source = (
        "function d(s){var k=navigator.userAgent.length; var o='';"
        "for(var i=0;i<s.length;i++){o+=String.fromCharCode(s.charCodeAt(i)^k);} return o;}\n"
        f"a(d('{enc}'));\n"
    )
    out, report = js.evaluate_with_interpreter(source)
    assert report["calls_decoded"] == 1
    assert '"env-secret"' in out


def test_wasm_multibyte_xor_recovery():
    key = b"K3Y!"
    plain = b"https://api.example.com/secret-token"
    segment = bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))
    data_payload = leb(1) + leb(0) + b"\x41\x00\x0b" + leb(len(segment)) + segment
    module = b"\x00asm\x01\x00\x00\x00" + section(11, data_payload)
    result = wasm.extract_data_strings(module)
    candidates = result["multibyte_xor_candidates"]
    assert any(c["key_hex"] == key.hex() and "https://api.example.com" in c["text"]
               for c in candidates)


def _build_decode_wasm(plaintext: bytes = b"https://api.example.com/secret") -> bytes:
    enc = bytes(b ^ 0x42 for b in plaintext)

    def name(text: str) -> bytes:
        raw = text.encode()
        return leb(len(raw)) + raw

    types = section(1, leb(1) + b"\x60\x00\x00")
    funcs = section(3, leb(1) + leb(0))
    mem = section(5, leb(1) + b"\x00\x01")
    exports = section(7, leb(2) + name("memory") + b"\x02\x00" + name("decode") + b"\x00\x00")
    body = (leb(1) + leb(1) + b"\x7f"
            + b"\x02\x40\x03\x40\x20\x00\x41" + leb(len(enc))
            + b"\x4f\x0d\x01\x20\x00\x20\x00\x2d\x00\x00\x41\xc2\x00\x73\x3a\x00\x00"
            + b"\x20\x00\x41\x01\x6a\x21\x00\x0c\x00\x0b\x0b\x0b")
    code = section(10, leb(1) + leb(len(body)) + body)
    data = section(11, leb(1) + leb(0) + b"\x41\x00\x0b" + leb(len(enc)) + enc)
    return b"\x00asm\x01\x00\x00\x00" + types + funcs + mem + exports + code + data


def test_dynamic_wasm_recovers_runtime_string(tmp_path):
    import shutil

    import pytest

    if not shutil.which("node"):
        pytest.skip("node unavailable")
    from unbla import dynamic

    target = tmp_path / "mod.wasm"
    target.write_bytes(_build_decode_wasm())
    result = dynamic.trace_wasm(str(target))
    assert result["available"] is True
    assert any("https://api.example.com/secret" in s for s in result["after"])


def test_dynamic_js_recovers_runtime_string(tmp_path):
    import shutil

    import pytest

    if not shutil.which("node"):
        pytest.skip("node unavailable")
    from unbla import dynamic

    key = len("Mozilla/5.0 UnBLA")
    enc = "".join(f"\\x{b ^ key:02x}" for b in b"token-42")
    source = (
        "var k=navigator.userAgent.length; var s='" + enc + "'; var o='';"
        "for(var i=0;i<s.length;i++){o+=String.fromCharCode(s.charCodeAt(i)^k);}"
        "fetch('https://api.example.com/' + o);\n"
    )
    target = tmp_path / "bundle.js"
    target.write_text(source)
    result = dynamic.trace_js(str(target))
    assert result["available"] is True
    assert any("token-42" in url for url in result["fetch"])


def test_tokenopt_pack_dedupes_and_respects_budget():
    from unbla import tokenopt

    decoy = "lorem ipsum decoy filler text\n" * 200
    inputs = [
        ("notes.txt", decoy + "secret-token found in decoder output\n"),
        ("copy.txt", decoy + "secret-token found in decoder output\n"),
        ("report.json", json.dumps({"format": "wasm", "indicators": ["stub_exports"],
                                     "exports": list(range(50)), "noise": "x" * 500})),
    ]
    packed, report = tokenopt.pack_context(inputs, budget=300)
    assert report["packed_tokens"] <= 300
    assert report["reduction_pct"] > 50
    assert "secret-token" in packed
    assert report["ladder"]["dropped"] >= 1

    again, report2 = tokenopt.pack_context(inputs, budget=300,
                                           seen_hashes=set(report["chunk_ids"]))
    assert report2["ladder"]["reused"] >= 1
    assert report2["chunks_selected"] < report["chunks_selected"]


def test_tokenopt_report_summary_keeps_facts():
    from unbla import tokenopt

    summary = tokenopt.summarize_json({
        "format": "asar", "integrity": {"verified": ["main.js"], "mismatched": ["bad.js"]},
        "files": [f"f{i}.js" for i in range(100)], "noise": {"deep": {"deeper": "drop me"}},
    })
    assert "format: asar" in summary
    assert "bad.js" in summary
    assert len(summary) < 400


def test_tokenopt_js_slice_keeps_decoder_drops_comments():
    from unbla import tokenopt

    source = ("// license header comment\n/* block */\n"
              "function decode(s){ return s.split('').reverse().join(''); }\n"
              "function boring(){ return 1; }\n"
              "fetch('https://api.example.com/secret');\n")
    sliced = tokenopt.js_slice(source)
    assert "function decode" in sliced
    assert "license header" not in sliced
    assert "api.example.com" in sliced


def test_tokenopt_estimate_monotonic():
    from unbla import tokenopt

    assert tokenopt.estimate_tokens("hello world") < tokenopt.estimate_tokens("hello world " * 50)


def test_benchmark_all_pass():
    result = benchmark.run_benchmark()
    assert result["passed"] == result["total"], result
