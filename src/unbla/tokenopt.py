"""Token optimizer: Ponytail-style minimalism for reverse-engineering context.

BLA exhausts AI models twice: decoys burn analyzer budgets, and the
resulting bloated artifacts burn model tokens. This module applies a
Ponytail-style ladder before anything reaches a model:

1. Does this chunk need to exist in context at all? (drop decoys,
   duplicates, boilerplate, base64 blobs, minified noise)
2. Is it already known? (reuse by chunk hash via a seen-set)
3. Does an UnBLA report already summarize it? (JSON -> key facts)
4. Is a slice enough? (JS: relevant functions + strings, not the bundle)
5. Minimum evidence that still proves the claim, packed under a
   hard token budget with stable headers for prompt caching.
"""

from __future__ import annotations

import hashlib
import json
import math
import re

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|[^\sA-Za-z0-9_]")
_KEYWORDS = {
    "error": 5, "indicator": 5, "decoy": 4, "stub": 4, "seal": 5, "digest": 4,
    "fetch": 4, "ipc": 4, "http": 3, "token": 4, "secret": 5, "key": 3,
    "decode": 4, "decoder": 4, "xor": 4, "rc4": 4, "export": 2, "function": 1,
    "integrity": 4, "mismatch": 5, "trap": 4, "honey": 4, "budget": 3,
    "counter": 3, "removed": 3, "dropped": 3, "password": 5, "auth": 4,
}
_IMPORTANT_KEYS = {
    "format", "indicators", "counter", "error", "passed", "total", "exports",
    "stub_exports", "files_extracted", "integrity", "seal_edges", "entangled",
    "calls_decoded", "decoders_evaluated", "strings", "xor_candidates",
    "multibyte_xor_candidates", "depth_before", "depth_after", "removed",
    "dropped", "quick_check", "module", "honey_map", "dead_branches",
}
_HEADER = ("# UnBLA context pack\n"
           "Rules: cite chunk ids (c-xxxxxxxxxx) for every claim. "
           "Dropped chunks were decoys/duplicates/boilerplate; "
           "reused chunks were already sent in an earlier turn.\n")


def estimate_tokens(text: str) -> int:
    total = 0
    for token in _TOKEN_RE.findall(text):
        total += max(1, math.ceil(len(token) / 4))
    return total


def _chunk_id(text: str) -> str:
    return "c-" + hashlib.sha256(text.encode()).hexdigest()[:10]


def _score(text: str) -> int:
    lowered = text.lower()
    score = sum(weight for word, weight in _KEYWORDS.items() if word in lowered)
    if "://" in text:
        score += 4
    return score


def _is_boilerplate(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return True
    if re.fullmatch(r"[A-Za-z0-9+/=\s]{200,}", stripped):
        return True  # base64 blob
    lines = [line for line in stripped.splitlines() if line.strip()]
    if lines and max(len(line) for line in lines) > 2000 and _score(text) < 3:
        return True  # minified noise without signal
    lowered = stripped.lower()
    if ("copyright" in lowered or "license" in lowered) and len(stripped) > 400:
        return True
    return False


def summarize_json(obj, _depth: int = 0) -> str:
    """Flatten a JSON report to decision-relevant facts only."""
    lines: list[str] = []

    def walk(value, path: str, depth: int):
        if depth > 3:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                walk(item, f"{path}.{key}" if path else key, depth + 1)
        elif isinstance(value, list):
            if not value:
                return
            segments = path.split(".")
            if any(seg in _IMPORTANT_KEYS for seg in segments) or depth <= 1:
                shown = value[:5]
                rendered = ", ".join(_scalar(v) for v in shown)
                extra = f" (+{len(value) - 5} more)" if len(value) > 5 else ""
                lines.append(f"- {path}: [{rendered}]{extra}")
        else:
            segments = path.split(".")
            if any(seg in _IMPORTANT_KEYS for seg in segments) or depth <= 1 or value not in (None, "", 0, False):
                lines.append(f"- {path}: {_scalar(value)}")

    def _scalar(value) -> str:
        text = json.dumps(value) if not isinstance(value, str) else value
        return text if len(text) <= 120 else text[:117] + "..."

    walk(obj, "", _depth)
    return "\n".join(lines)


def strip_js_comments(source: str) -> str:
    out = []
    i = 0
    in_str = None
    esc = False
    while i < len(source):
        ch = source[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in "'\"`":
            in_str = ch
            out.append(ch)
            i += 1
        elif source.startswith("//", i):
            end = source.find("\n", i)
            i = len(source) if end == -1 else end
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            i = len(source) if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def js_slice(source: str) -> str:
    """Keep relevant JS functions/strings; drop comments and noise."""
    from . import js as js_mod

    cleaned = strip_js_comments(source)
    parts: list[str] = []
    for name, params, body in js_mod._extract_functions(cleaned):
        snippet = f"function {name}({', '.join(p for p, _ in params)}) {{{body}}}"
        if _score(snippet) >= 2 or "://" in snippet:
            parts.append(snippet if len(snippet) <= 1500 else snippet[:1500] + "\n/* truncated */")
    for line in cleaned.splitlines():
        stripped = line.strip()
        if stripped.startswith(("module.exports", "exports.", "export ")):
            parts.append(stripped)
    raw_strings = js_mod.extract_strings(cleaned)
    if isinstance(raw_strings, dict):
        strings = [item for value in raw_strings.values() if isinstance(value, list)
                   for item in value if isinstance(item, str)]
    else:
        strings = [item for item in raw_strings if isinstance(item, str)]
    interesting = [s for s in strings if "://" in s or _score(s) >= 3][:30]
    if interesting:
        parts.append("// strings: " + json.dumps(interesting))
    seen_lines: set[str] = set()
    deduped = []
    for part in parts:
        for line in part.splitlines():
            if line.strip() and line not in seen_lines:
                seen_lines.add(line)
                deduped.append(line)
    return "\n".join(deduped)


def _chunks_for(name: str, text: str) -> list[dict]:
    chunks = []
    parsed = None
    if name.endswith(".json"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
    if parsed is not None:
        summary = summarize_json(parsed)
        chunks.append({"source": name, "title": "report summary", "text": summary,
                       "tier": "summarize"})
        return chunks
    if name.endswith((".js", ".mjs", ".cjs")):
        sliced = js_slice(text)
        if sliced:
            chunks.append({"source": name, "title": "js slice", "text": sliced, "tier": "slice"})
        return chunks
    lines = text.splitlines()
    block_lines: list[str] = []
    block_tokens = 0
    start_line = 1
    for index, line in enumerate(lines, start=1):
        block_lines.append(line)
        block_tokens += estimate_tokens(line)
        if block_tokens >= 120:
            block = "\n".join(block_lines).strip()
            if block:
                chunks.append({"source": name, "title": f"lines {start_line}-{index}",
                               "text": block, "tier": "keep"})
            block_lines = []
            block_tokens = 0
            start_line = index + 1
    block = "\n".join(block_lines).strip()
    if block:
        chunks.append({"source": name, "title": f"lines {start_line}-{len(lines)}",
                       "text": block, "tier": "keep"})
    return chunks


def pack_context(inputs: list[tuple[str, str]], budget: int = 8000,
                 seen_hashes: set[str] | None = None) -> tuple[str, dict]:
    """Pack inputs into a minimal context under a hard token budget."""
    seen_hashes = seen_hashes or set()
    raw_tokens = sum(estimate_tokens(text) for _, text in inputs)
    ladder = {"dropped": 0, "reused": 0, "summarized": 0, "sliced": 0, "kept": 0}
    candidates: list[dict] = []
    seen_now: set[str] = set()
    for name, text in inputs:
        for chunk in _chunks_for(name, text):
            cid = _chunk_id(chunk["text"])
            chunk["id"] = cid
            chunk["tokens"] = estimate_tokens(chunk["text"])
            chunk["score"] = _score(chunk["text"])
            if _is_boilerplate(chunk["text"]) or cid in seen_now:
                ladder["dropped"] += 1
                continue
            seen_now.add(cid)
            if cid in seen_hashes:
                ladder["reused"] += 1
                continue
            ladder[{"summarize": "summarized", "slice": "sliced"}.get(chunk["tier"], "kept")] += 1
            candidates.append(chunk)

    candidates.sort(key=lambda c: (-(c["score"] / max(1, c["tokens"])), -c["score"]))
    selected: list[dict] = []
    used = estimate_tokens(_HEADER)
    for chunk in candidates:
        cost = chunk["tokens"] + 12
        remaining = budget - used
        if used + cost <= budget:
            selected.append(chunk)
            used += cost
        elif remaining > 60:
            truncated_lines = []
            truncated_tokens = 0
            for line in chunk["text"].splitlines():
                line_tokens = estimate_tokens(line)
                if truncated_tokens + line_tokens > remaining - 12:
                    break
                truncated_lines.append(line)
                truncated_tokens += line_tokens
            if truncated_lines:
                chunk = {**chunk, "text": "\n".join(truncated_lines),
                         "title": chunk["title"] + " (truncated)",
                         "tokens": truncated_tokens}
                selected.append(chunk)
                used += truncated_tokens + 12
    selected.sort(key=lambda c: (c["source"], c["title"]))

    parts = [_HEADER]
    for chunk in selected:
        parts.append(f"\n## {chunk['id']} · {chunk['source']} · {chunk['title']}\n{chunk['text']}\n")
    packed = "".join(parts)
    packed_tokens = estimate_tokens(packed)
    report = {
        "raw_tokens": raw_tokens,
        "packed_tokens": packed_tokens,
        "reduction_pct": round(100 * (1 - packed_tokens / raw_tokens), 1) if raw_tokens else 0.0,
        "budget": budget,
        "chunks_total": len(candidates) + ladder["dropped"] + ladder["reused"],
        "chunks_selected": len(selected),
        "ladder": ladder,
        "chunk_ids": [c["id"] for c in selected],
    }
    return packed, report


def estimate_report(inputs: list[tuple[str, str]]) -> dict:
    files = [{"name": name, "chars": len(text), "tokens": estimate_tokens(text)}
             for name, text in inputs]
    return {"files": files, "total_tokens": sum(f["tokens"] for f in files)}
