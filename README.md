<p align="center">
  <img src="assets/logo.webp" alt="UnBLA logo — a geometric U breaking into glowing circuit nodes" width="180">
</p>

<h1 align="center">UnBLA</h1>

<p align="center"><strong>Make reverse engineering work again on BLA-hardened artifacts.</strong></p>

<p align="center">
  <a href="https://github.com/vivekghodekar001/unbla/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/vivekghodekar001/unbla/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%2B-blue">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-green">
  <img alt="Benchmark" src="https://img.shields.io/badge/benchmark-15%2F15-brightgreen">
</p>

BLA ([qybaihe/bla](https://github.com/qybaihe/bla)) protects software releases against AI reverse-engineering agents by **poisoning** analyzers with decoys, **exhausting** their default resource budgets, and **entangling** artifacts with self-seals. UnBLA is the counter-toolkit: it restores analyzability for **authorized** reverse engineering — your own software, CTF/CrackMe challenges, malware analysis, interoperability work, and security research.

> **Authorized use only.** Use UnBLA on software you own, CTF/CrackMe challenges, malware samples, and artifacts you are authorized to analyze. Do not use it to crack licenses, bypass DRM, or clone other people's proprietary products.

## Table of contents

- [Why this works](#why-this-works)
- [BLA mechanism → UnBLA counter](#bla-mechanism--unbla-counter)
- [Install](#install)
- [Quickstart](#quickstart)
- [Step-by-step: use UnBLA with any AI model](#step-by-step-use-unbla-with-any-ai-model)
- [Copy-paste prompts for AI agents](#copy-paste-prompts-for-ai-agents)
- [Artifact recipes](#artifact-recipes)
- [Command reference](#command-reference)
- [Measured results](#measured-results-synthetic-bla-shield-fixtures)
- [Scope boundaries](#scope-boundaries)
- [FAQ](#faq)
- [Contributing](#contributing)
- [License](#license)

## Why this works

Most BLA shields are not cryptography. They are budget trips and inert decoys:

- REA's limits are mostly **per-call defaults the caller can raise** — BLA's own validation report says so, and REA's errors name the setting to raise.
- Decoys live in **inert places**: WASM custom sections and stub exports, ASAR header padding, over-nested model metadata, SQLite trap columns, DNS answer floods, unknown BEAM chunks. Strip them and the real artifact is still there.
- What static analysis cannot see (encrypted JS strings, runtime state entanglement) yields to **dynamic analysis**: run the artifact in a sandbox and trace what it actually does. An independent experiment on BLA v3.6.0 found a shell-capable agent reconstructed hardened targets at only 1.86×–3.58× baseline tokens and passed all functional checks.

UnBLA packages those three moves: **raise budgets → strip decoys → trace dynamically**. It also attacks BLA's second exhaustion channel — model tokens — with a Ponytail-style **token optimizer** that packs only minimum evidence into the model's context (see [Token optimizer](#token-optimizer)).

```mermaid
flowchart LR
    A[BLA-hardened artifact] --> B[unbla inspect]
    B --> C[unbla budgets]
    C --> D[Strip decoys<br/>wasm / asar / js / sqlite / gguf / safetensors / pcap / beam]
    D --> E[unbla sealgraph]
    E --> F{Strings still hidden?}
    F -->|static decoders| G[JS decoder evaluation<br/>+ mini-interpreter]
    F -->|runtime-only| H[Dynamic harnesses<br/>--dynamic]
    G --> I[Analyzer / AI agent<br/>REA · Ghidra · jadx · LLM]
    H --> I
    I --> J[Reconstruct + verify]
```

## BLA mechanism → UnBLA counter

| BLA shield | Counter |
|---|---|
| ASAR header padded past 16 MiB | `unbla budgets` (`asar.max_header_bytes` → 256 MiB) + `unbla asar` (validated pickle framing, direct JSON parse, offset checks, unpacked/link reporting, traversal-safe extraction) |
| WASM export decoys vs Wabt interface cap | `unbla budgets` (`max_interface_bytes` → 512 MiB) + `unbla wasm` (import-aware stub-export pruning, decoy custom sections dropped, `name` section kept, output re-parsed) |
| JS semantic budgets (alias/getter/primitive) | `unbla budgets` (`semantic_precision: high`) |
| JS string tables + decoder functions | `unbla js` inlines decoder calls back to literal strings |
| JS XOR / cyclic-key / atob / reverse / numeric-array string encryption | `unbla js` statically evaluates decoder functions at call sites (no untrusted code executed) |
| Arbitrary decoder logic (custom loops, RC4-style ciphers, environment-derived keys) | `unbla js` safe mini-interpreter evaluates decoder functions with controlled environment profiles — no host access, hard step budget |
| Runtime-only strings (WASM self-decoding, JS runtime keys) | `unbla wasm --dynamic` / `unbla js --dynamic` Node harnesses: stub imports/host, capture decoded strings, fetches, memory dumps |
| Repeating-key XOR payloads | multi-byte XOR recovery by per-position key scoring (key lengths 2–16) |
| WASM data-segment string hiding (incl. single-byte XOR) | `unbla wasm` / `unbla inspect` recover plain + XOR strings from data segments |
| ASAR integrity blocks | `unbla asar` verifies SHA-256 integrity hashes per file |
| Self-seal / sidecar entanglement | `unbla sealgraph` maps every embedded SHA-256 digest to the sibling it seals; analyze copies, never the sealed original |
| Honey source maps | `unbla js` decodes VLQ mappings and checks positions against code bounds |
| SQLite trap columns / honey tables | `unbla sqlite` (base columns copied with types/PKs/defaults; trap expressions never evaluated; destination `quick_check` verified) |
| Safetensors metadata nesting > 32 (fixed cap) | `unbla safetensors` (flatten metadata; tensor offsets/dtype sizes validated; tensor bytes preserved) |
| GGUF metadata array nesting > 32 (fixed cap) | `unbla gguf` (flatten deep values; unchanged KVs byte-preserved; tensor alignment recomputed) |
| PCAP DNS flood vs fixed 8 MiB tshark cap | `unbla pcap` (PCAP + PCAPNG; Ethernet/SLL/raw-IP; flood packets dropped) |
| BEAM chunk flood vs 64-chunk budget | `unbla budgets` (`max_chunks`) + `unbla beam` (standard chunks kept; module atoms reported) |
| EVM densification to 4 MiB input cap | `unbla budgets` (`producer_limits.input_bytes`) |
| Flutter pool URI/token caps | `unbla budgets` (`uri_limit`, `token_limit`) |
| Electron fuse sentinels > 32 (fixed cap) | `unbla asar` extraction ignores fuse sentinels entirely |
| Token exhaustion (decoys + bloated context burn model tokens) | `unbla tokenopt` Ponytail-style ladder: drop decoys/duplicates, reuse seen chunks by hash, summarize reports, slice JS, pack minimum evidence under a hard token budget |

## Install

Requirements: Python 3.11+. Node.js is optional and only needed for the `--dynamic` harnesses.

```bash
git clone https://github.com/vivekghodekar001/unbla.git
cd unbla
pip install -e .
unbla benchmark   # sanity check: 14/14
```

For development:

```bash
pip install -e . pytest
python -m pytest -q
```

## Quickstart

Always work on a **copy** of the artifact. BLA's self-seal binds sibling files by hash; analyzing a copy keeps the original sealed and your evidence clean.

```bash
unbla inspect app.wasm             # detect format + BLA indicators (read-only)
unbla budgets > rea-budgets.json   # raised REA budget preset
unbla wasm app.wasm app.clean.wasm # strip decoys, recover strings
unbla sealgraph ./extracted        # map self-seal digest references
unbla js bundle.js --output bundle.clean.js
unbla js bundle.js --dynamic       # runtime string capture (sandbox only)
unbla tokenopt pack inspect.json bundle.clean.js --budget 8000 --output context.md
```

Then run your analyzer (REA, Ghidra, jadx, or your AI agent) on the cleaned copy with the raised budgets. The full workflow is in [docs/playbook.md](docs/playbook.md), and the AI-agent workflow is in [docs/ai-agent-guide.md](docs/ai-agent-guide.md).

## Step-by-step: use UnBLA with any AI model

UnBLA is model-agnostic: it is a CLI that emits JSON reports, so any AI system that can run shell commands — or any human pasting outputs into a chat — can drive it. The pattern is identical for ChatGPT, Claude, Gemini, Copilot, Cursor, local LLM agents, and MCP/REA setups.

### Step 0 — Set the rules for the model

Tell the model the authorization scope and the evidence standard before it touches the artifact:

- Work only on a copy; never modify or run the sealed original in production.
- Every claim must cite an UnBLA JSON report field, a file offset, or a traced runtime value.
- Decoded strings are evidence only when they come from `unbla js`, the mini-interpreter, or a dynamic trace — never guess a string.
- Untrusted artifacts run only in a disposable sandbox/VM.

### Step 1 — Inspect before analyzing

```bash
unbla inspect <artifact>
```

Give the JSON output to the model. It names the format, the BLA indicators present (stub exports, header padding, nesting depth, trap columns, DNS floods, honey maps), and the counter command to run next. This stops the model from wasting its budget on decoys.

### Step 2 — Raise the budgets

```bash
unbla budgets > rea-budgets.json
```

Apply the preset to your REA/analyzer calls. This alone defeats every shield that relies on a default limit. If your agent framework exposes per-call limits, map the JSON keys onto them; if it does not, pass the cleaned artifacts from Step 3 instead.

### Step 3 — Strip decoys and extract real files

Run the counter for the format (see [Artifact recipes](#artifact-recipes)). Each command prints a JSON report of exactly what it removed — paste that report into the model's context so its notes cite removals instead of rediscovering them.

### Step 4 — Map the seals

```bash
unbla sealgraph <directory-or-asar>
```

The output lists every embedded SHA-256 digest and the sibling file it seals. Give this to the model before it proposes edits: sealed siblings must be analyzed as a graph, not stripped blindly.

### Step 5 — Recover hidden strings

```bash
unbla js bundle.js --map bundle.js.map --output bundle.clean.js
```

This inlines string-array decoders, statically evaluates XOR/cyclic-key/atob/reverse/numeric-array decoders, runs the safe mini-interpreter for arbitrary decoder logic (RC4-style ciphers, environment-derived keys), recovers repeating-key XOR payloads, and validates the source map. The cleaned JS replaces decoder calls with literals the model can read directly.

### Step 6 — Trace what only exists at runtime

```bash
unbla js bundle.js --dynamic
unbla wasm module.wasm module.clean.wasm --dynamic
```

The JS harness captures decoded strings, fetch URLs, and globals from an instrumented vm; the WASM harness stubs imports, calls exports, and dumps memory before/after. Feed the JSON back to the model as ground truth for runtime behavior. Run untrusted JS only in a disposable VM — Node's vm is instrumentation, not a security boundary.

### Step 7 — Analyze, reconstruct, verify

Point the model at the cleaned copy plus the JSON reports. Require differential verification: same inputs → same outputs between the artifact and the reconstruction. Record which BLA shields were hit and which counter defeated each; that table is the most useful artifact for the next analyst.

## Token optimizer

BLA wastes tokens twice: decoys burn analyzer budgets, then the bloated artifact burns model context. `unbla tokenopt` applies a Ponytail-style ladder before anything reaches a model — the smallest context that still proves the claim:

| Rung | Question | Action |
|---|---|---|
| 1 | Does this chunk need to exist in context? | Drop decoys, duplicates, boilerplate, base64 blobs, minified noise |
| 2 | Is it already known? | Reuse by chunk hash (`--seen`) instead of resending |
| 3 | Does a report already summarize it? | JSON reports → key facts only (`tokenopt report`) |
| 4 | Is a slice enough? | JS → relevant functions + strings, comments stripped |
| 5 | Minimum evidence? | Greedy pack by evidence density under a hard `--budget`, stable header for prompt caching |

```bash
unbla tokenopt estimate bundle.js inspect.json
unbla tokenopt pack inspect.json bundle.clean.js sealgraph.json --budget 8000 --output context.md
unbla tokenopt report inspect.json --output inspect.summary.md
```

Every pack prints raw vs packed token estimates and the reduction percentage, and every chunk carries an id (`c-xxxxxxxxxx`) the model must cite. Measured on this repo's own README + playbook: 6,949 raw tokens packed to 494 at a 500-token budget (**92.9% reduction**); the benchmark fixture packs **96.3% smaller** while keeping the key fact.

## Copy-paste prompts for AI agents

**Master prompt (any model with shell access):**

```text
You are analyzing a BLA-hardened artifact I am authorized to reverse engineer.
Work only on copies. First run `unbla inspect <artifact>` and `unbla budgets`.
Then run the format counter UnBLA names, then `unbla sealgraph` on any
extracted directory. For JS, run `unbla js <bundle> --output <clean>` and use
only strings UnBLA recovered. If strings remain hidden, run the `--dynamic`
harness in the sandbox. Cite every claim with an UnBLA JSON field, offset, or
traced value. Never guess decoded strings. Finish with a shield→counter table
and differential verification results.
```

**Chat-only model (no shell):** run the commands yourself and paste, in order: (1) `unbla inspect` JSON, (2) the counter's JSON report, (3) `unbla sealgraph` JSON, (4) the cleaned file or its recovered strings. Ask the model to analyze only from those inputs and to flag anything it cannot verify.

**MCP / REA agents:** apply `rea-budgets.json` to every REA call, preprocess fixed-cap artifacts with the matching `unbla` command, and pass cleaned copies to REA. Keep UnBLA reports in the agent's working notes so decoy removals are never re-litigated.

## Artifact recipes

| Artifact | Commands |
|---|---|
| Electron app | `unbla asar app.asar --extract ./extracted` → `unbla sealgraph ./extracted` → `unbla js extracted/main.js --output main.clean.js` |
| WASM module | `unbla inspect app.wasm` → `unbla wasm app.wasm app.clean.wasm --dynamic` |
| JS bundle | `unbla js bundle.js --map bundle.js.map --output bundle.clean.js` → `--dynamic` if strings remain |
| ML model | `unbla safetensors model.safetensors model.clean.safetensors` or `unbla gguf model.gguf model.clean.gguf` |
| SQLite DB | `unbla sqlite app.db app.clean.db` |
| Packet capture | `unbla pcap capture.pcap capture.clean.pcap` |
| Erlang BEAM | `unbla beam module.beam module.clean.beam` |

## Command reference

| Command | Purpose |
|---|---|
| `unbla inspect <file>` | Detect format + BLA indicators (read-only) |
| `unbla budgets` | Raised REA budget preset (JSON) |
| `unbla benchmark` | Synthetic BLA-shield counter benchmark |
| `unbla wasm <in> <out> [--dynamic]` | Prune stub exports/custom sections; recover data-segment strings |
| `unbla asar <in> --extract <dir>` | Validated extraction; integrity verification; padding ignored |
| `unbla js <in> [--map <map>] [--output <out>] [--dynamic]` | Deobfuscate, evaluate decoders, validate source map |
| `unbla sealgraph <dir-or-asar>` | Map SHA-256 self-seal references between files |
| `unbla safetensors <in> <out>` | Flatten nested metadata; validate tensor offsets |
| `unbla gguf <in> <out>` | Flatten deep metadata; preserve alignment |
| `unbla sqlite <in> <out>` | Copy base data; drop trap columns; verify `quick_check` |
| `unbla pcap <in> <out>` | Drop DNS flood packets (PCAP + PCAPNG) |
| `unbla beam <in> <out>` | Keep standard chunks; report module atoms |
| `unbla tokenopt estimate <files...>` | Estimate tokens per file |
| `unbla tokenopt pack <files...> --budget N --output <md>` | Pack minimum-evidence context under a token budget |
| `unbla tokenopt report <report.json>` | Summarize a JSON report to key facts |

All commands print JSON reports and exit `2` with a clean error on malformed input. Outputs are written atomically.

## Measured results (synthetic BLA-shield fixtures)

`unbla benchmark` builds an artifact mimicking each documented shield, runs the counter, and verifies the invariant that matters. Current run: **15/15 passed**, plus **28 unit tests** green.

| Case | Result |
|---|---|
| wasm | exports 3→2 (decoy stub dropped, imported function kept), output re-parses |
| asar | 2 MiB header padding ignored, unpacked file reported |
| safetensors | metadata depth 40→1, tensor bytes preserved |
| gguf | depth 41 flattened, 32-byte tensor alignment kept |
| sqlite | trap columns dropped, destination `quick_check` ok |
| js | 2 decoder calls inlined to literals |
| js_decoders | XOR decoder call statically evaluated to `"secret-token"` |
| js_interp | RC4 decoder evaluated by mini-interpreter |
| wasm_strings | XOR data-segment string recovered |
| wasm_dynamic | WASM self-decoding string recovered dynamically |
| js_dynamic | environment-derived key recovered dynamically |
| sealgraph | sibling seal edge mapped |
| tokenopt | context packed 96.3% smaller, key fact kept |
| pcap | 1 DNS flood packet dropped |
| beam | module identified, decoy chunk dropped |

These measure counter correctness on fixtures built from BLA's documented mechanisms — not performance against any specific BLA release or intensity setting.

## Scope boundaries

- The static-analysis boundary is solved in layers: known decoder families are evaluated directly; arbitrary decoder logic in the supported JS subset (custom loops, RC4-style ciphers, environment-derived keys) is evaluated by the safe mini-interpreter under controlled environment profiles; repeating-key XOR payloads are recovered statistically; and runtime-only strings are captured by the Node dynamic harnesses (`--dynamic`), which stub host access and dump what the artifact computes. The one remaining impossibility is information-theoretic: a key that exists nowhere in the artifact or its runtime environment (e.g. a server-held secret never sent to the client) cannot be recovered by any tool.
- Dynamic JS tracing uses Node's vm as instrumentation, not a security boundary — run untrusted artifacts only in a disposable VM/container. The WASM harness grants no host access beyond stub imports. The mini-interpreter never executes host code.
- Cleaned outputs are **analysis copies**. Stripping decoy exports or flattening metadata changes the artifact; a self-sealed original will (correctly) reject a cleaned copy at runtime. Use `unbla sealgraph` to map the seals and analyze copies; do not ship cleaned files as replacements for sealed originals.
- Parsers are bounds-checked and fail with clean errors on malformed input, but exotic format variants may still need the dynamic route.

## FAQ

**Does UnBLA work with my AI model?** Yes. UnBLA is a CLI with JSON output. Shell-capable agents run it directly; chat-only models consume its reports and cleaned files. See [Step-by-step](#step-by-step-use-unbla-with-any-ai-model).

**How does the token optimizer help?** BLA's decoys inflate everything a model must read. `unbla tokenopt pack` drops decoys/duplicates, reuses already-sent chunks by hash, summarizes reports, slices JS to relevant functions, and packs minimum evidence under your token budget — then reports the exact reduction.

**Do I need Node.js?** Only for `--dynamic`. Everything else is pure Python (standard library only).

**Will cleaned files run in production?** No. They are analysis copies. A self-sealed original will reject them, correctly. Analyze copies; ship nothing cleaned.

**What if a decoder uses a key I cannot see?** If the key is derived from the artifact or its environment, the mini-interpreter profiles or the dynamic harness recover it. If the key never reaches the client, no tool can recover it.

## Contributing

Issues and pull requests are welcome. New counters should ship with a synthetic fixture in `unbla benchmark` and a unit test proving the invariant that matters (bytes preserved, output re-parses, integrity verified). Keep parsers bounds-checked and fail with clean errors on malformed input.

## License

MIT
