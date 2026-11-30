# Using UnBLA with AI agents

UnBLA is designed to be driven by AI models. It exposes a small CLI, every command prints JSON, and every destructive step works on copies. This guide shows the exact loop for shell-capable agents, chat-only models, and MCP/REA setups.

## The loop

1. **Inspect** — `unbla inspect <artifact>`. The JSON names the format, BLA indicators, and the counter to run. Give this to the model first; it prevents wasted budget on decoys.
2. **Budget** — `unbla budgets > rea-budgets.json`. Apply the preset to REA/analyzer calls, or map its keys onto your framework's per-call limits.
3. **Strip** — run the format counter (`wasm`, `asar`, `js`, `sqlite`, `safetensors`, `gguf`, `pcap`, `beam`). Paste the JSON report into the model's context; removals become cited facts.
4. **Seal-map** — `unbla sealgraph <dir-or-asar>`. The model must know which siblings seal each other before proposing edits.
5. **Decode** — `unbla js <bundle> --output <clean>`. Decoder calls become literals via static evaluation and the safe mini-interpreter (custom loops, RC4-style ciphers, environment-derived keys).
6. **Pack** — `unbla tokenopt pack <reports-and-cleaned-files> --budget 8000 --output context.md`. Token Optimizer ladder: drop decoys/duplicates, reuse seen chunks by hash (`--seen`), summarize JSON reports, slice JS, pack minimum evidence. Send the pack — not raw artifacts — to the model, and require chunk-id citations.
7. **Trace** — `unbla js <bundle> --dynamic` or `unbla wasm <in> <out> --dynamic` when strings exist only at runtime. Sandbox untrusted JS in a disposable VM.
8. **Verify** — differential tests: same inputs → same outputs. End with a shield→counter table.

## Evidence rules for the model

- Cite every claim with an UnBLA JSON field, a file offset, or a traced runtime value.
- Never guess a decoded string; strings come from `unbla js`, the mini-interpreter, or a dynamic trace.
- Treat flagged source maps as hostile; work from code, not mappings.
- Analyze copies only; never ship cleaned files as replacements for sealed originals.

## Prompt templates

### Shell-capable agent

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

### Chat-only model

Run the commands yourself and paste, in order:

1. `unbla inspect` JSON
2. The counter's JSON report
3. `unbla sealgraph` JSON (when siblings exist)
4. The cleaned file, or its recovered strings

Ask the model to analyze only from those inputs and to flag anything it cannot verify.

### MCP / REA agents

- Apply `rea-budgets.json` to every REA call.
- Preprocess fixed-cap artifacts with the matching `unbla` command before REA sees them.
- Keep UnBLA reports in working notes so decoy removals are never re-litigated.
- When REA still fails, read its error: REA names the setting to raise. Raise it, or preprocess harder.

## Failure handling

| Symptom | Next step |
|---|---|
| Analyzer budget error | Raise the named budget from `rea-budgets.json`, or preprocess with the format counter |
| Strings still encoded after `unbla js` | Run `--dynamic`; check mini-interpreter report for unsupported constructs |
| Cleaned copy rejected at runtime | Expected for sealed originals; analyze the copy, trace the original in a sandbox |
| Parser error (exit 2) | Malformed or exotic variant; fall back to dynamic tracing and file an issue with the fixture |
