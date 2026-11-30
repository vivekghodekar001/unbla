# Playbook: analyzing a BLA-hardened artifact

Work on a **copy**. BLA's self-seal binds sibling artifacts by hash; analyzing a copy keeps the original sealed and your evidence clean.

## Step 0 — Inspect first

```bash
unbla inspect <artifact>
```

This detects the format, lists BLA indicators (stub exports, header padding, nesting depth, trap columns, DNS floods, honey maps), and names the counter command to run.

## Step 1 — Raise the budgets first

```bash
unbla budgets > rea-budgets.json
```

Apply the preset to your REA/analyzer calls. This alone defeats every shield that relies on a default limit: ASAR header size, WASM interface bytes, BEAM chunks, JS semantic budgets, EVM input bytes, Flutter pool caps. BLA's own report confirms these are caller-raisable.

## Step 2 — Strip inert decoys (fixed caps)

For caps no setting can raise, preprocess the copy:

```bash
unbla safetensors model.safetensors model.clean.safetensors   # metadata depth 40+ -> shallow
unbla gguf model.gguf model.clean.gguf                        # nested arrays -> JSON strings
unbla pcap capture.pcap capture.clean.pcap                    # DNS floods dropped
unbla sqlite app.db app.clean.db                              # trap columns dropped, base data copied
unbla wasm app.wasm app.clean.wasm                            # custom sections + stub exports gone
unbla beam module.beam module.clean.beam                      # unknown chunks gone
unbla asar app.asar --extract ./extracted                     # real files out, padding ignored
```

Each command prints a JSON report of exactly what it removed, so your analysis notes can cite it.

## Step 3 — JS: strings and maps

```bash
unbla js bundle.js --map bundle.js.map --output bundle.clean.js
unbla sealgraph ./extracted   # which digests seal which siblings?
```

Decoder calls (string-array, XOR, cyclic-key, atob+XOR, reverse, numeric-array) are evaluated statically and replaced with literals in the output file. You also get every string literal, decoded base64/hex candidates, URL and IPC-channel-shaped strings, a dead-branch count, and a honey-map verdict (VLQ-decoded mapping positions vs code bounds). Treat a flagged map as hostile: ignore it and work from the code.

## Step 4 — Dynamic trace (built in)

When strings only exist at runtime, use the harnesses instead of hand-rolling a sandbox:

```bash
unbla js bundle.js --dynamic        # instrumented vm: decoded strings, fetches, globals
unbla wasm module.wasm out.wasm --dynamic   # stub imports, call exports, dump memory
```

The JS harness runs in Node's vm with stubbed host access — treat it as instrumentation, not isolation, and use a disposable VM for untrusted code. The WASM harness grants no host access beyond stub imports. Both run with hard timeouts. Capture decoded strings, IPC payloads, and file paths from the JSON report, then feed them back into step 3. For self-sealed siblings, trace cross-artifact calls instead of stripping seals — the calls reveal the real dependency graph.

Never run untrusted artifacts outside a sandbox, and never run analysis copies in production.

## Step 5 — Reconstruct and verify

Rebuild the logic you recovered as clean source, then verify with differential tests (same inputs → same outputs). Record which BLA shields you hit and which counter defeated each; that table is the most useful artifact for the next analyst.
