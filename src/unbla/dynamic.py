"""Dynamic harnesses: recover runtime-derived strings via Node.

Static analysis cannot recover keys that only exist at runtime
(environment-derived values, WASM self-decoding). These harnesses run
the artifact in a Node subprocess with stubbed host access and capture
what it computes:

- JS: vm context with instrumented String.fromCharCode/atob/fetch and
  controlled navigator/location profiles. NOTE: Node's vm is
  instrumentation, not a security boundary — run untrusted artifacts
  only inside a disposable VM/container.
- WASM: instantiate with stub imports, call exported functions, and
  dump memory strings before/after. WASM has no host access beyond
  the imports we stub.

Both run with hard timeouts and a minimal environment.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

_JS_RUNNER = r"""
import vm from 'node:vm';
import fs from 'node:fs';
const src = fs.readFileSync(process.argv[2], 'utf8');
const logs = { fromCharCode: [], fetch: [], console: [], globals: {}, error: null };
const sandbox = {
  console: { log: (...a) => logs.console.push(a.join(' ')), warn: () => {}, error: () => {} },
  navigator: { userAgent: 'Mozilla/5.0 UnBLA', language: 'en-US' },
  location: { href: 'https://example.com/', hostname: 'example.com' },
  document: { cookie: '', title: '' },
  fetch: (u) => { logs.fetch.push(String(u)); return Promise.resolve({ text: async () => '', json: async () => ({}) }); },
  atob: (s) => Buffer.from(s, 'base64').toString('binary'),
  btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  setTimeout: () => 0, setInterval: () => 0,
  __logs: logs.fromCharCode,
};
sandbox.window = sandbox; sandbox.self = sandbox; sandbox.globalThis = sandbox;
const ctx = vm.createContext(sandbox);
vm.runInContext(`(() => { const orig = String.fromCharCode;
  String.fromCharCode = (...c) => { const r = orig(...c); globalThis.__logs.push(r); return r; }; })()`, ctx);
try { vm.runInContext(src, ctx, { timeout: 1000 }); } catch (e) { logs.error = String(e).slice(0, 200); }
for (const [k, v] of Object.entries(sandbox)) {
  if (typeof v === 'string' && v.length >= 4) logs.globals[k] = v;
}
logs.fromCharCode = logs.fromCharCode.filter(s => s.length >= 4).slice(0, 50);
console.log(JSON.stringify(logs));
"""

_WASM_RUNNER = r"""
import fs from 'node:fs';
const bytes = fs.readFileSync(process.argv[2]);
function stringsFromMemory(mem) {
  const u = new Uint8Array(mem.buffer);
  const out = []; let cur = '';
  for (const b of u) {
    if (b >= 32 && b <= 126) { cur += String.fromCharCode(b); }
    else { if (cur.length >= 4) out.push(cur); cur = ''; }
  }
  if (cur.length >= 4) out.push(cur);
  return out.slice(0, 100);
}
const mod = new WebAssembly.Module(bytes);
const importObject = {};
const stubFn = () => 0;
for (const imp of WebAssembly.Module.imports(mod)) {
  importObject[imp.module] ??= {};
  if (imp.kind === 'function') importObject[imp.module][imp.name] = stubFn;
  else if (imp.kind === 'memory') importObject[imp.module][imp.name] = new WebAssembly.Memory({ initial: 1 });
  else if (imp.kind === 'table') importObject[imp.module][imp.name] = new WebAssembly.Table({ initial: 1, element: 'anyfunc' });
  else if (imp.kind === 'global') importObject[imp.module][imp.name] = new WebAssembly.Global({ value: 'i32' }, 0);
}
const instance = new WebAssembly.Instance(mod, importObject);
const mem = Object.values(instance.exports).find(v => v instanceof WebAssembly.Memory)
  || Object.values(importObject).map(o => o.memory).find(Boolean);
const before = mem ? stringsFromMemory(mem) : [];
const calls = [];
for (const [name, exp] of Object.entries(instance.exports)) {
  if (typeof exp === 'function') {
    try { const r = exp(); calls.push({ name, ok: true, result: String(r) }); }
    catch (e) { calls.push({ name, ok: false, error: String(e).slice(0, 120) }); }
  }
}
const after = mem ? stringsFromMemory(mem) : [];
console.log(JSON.stringify({ before, after, calls }));
"""


def _run_node(runner_source: str, target_path: str, timeout: int = 5) -> dict:
    node = shutil.which("node")
    if not node:
        return {"available": False, "error": "node not found on PATH"}
    with tempfile.TemporaryDirectory() as tmp:
        runner = Path(tmp) / "runner.mjs"
        runner.write_text(runner_source)
        env = {"PATH": os.environ.get("PATH", "")}
        try:
            proc = subprocess.run([node, str(runner), str(Path(target_path).resolve())],
                                  capture_output=True, text=True, timeout=timeout,
                                  env=env, cwd=tmp)
        except subprocess.TimeoutExpired:
            return {"available": True, "error": f"timeout after {timeout}s"}
    lines = [line for line in proc.stdout.strip().splitlines() if line.strip()]
    if not lines:
        return {"available": True, "error": proc.stderr.strip()[:300] or "no output"}
    try:
        result = json.loads(lines[-1])
    except json.JSONDecodeError:
        return {"available": True, "error": "unparsable runner output"}
    result["available"] = True
    return result


def trace_js(path: str) -> dict:
    """Run JS in an instrumented vm; capture decoded strings and fetches."""
    return _run_node(_JS_RUNNER, path)


def trace_wasm(path: str) -> dict:
    """Instantiate WASM with stub imports; dump memory strings around calls."""
    return _run_node(_WASM_RUNNER, path)
