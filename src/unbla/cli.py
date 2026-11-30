"""UnBLA command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from . import asar, beam, benchmark, budgets, dynamic, gguf, inspect as inspect_mod, js, pcap, safetensors, sealgraph, sqlite_clean, tokenopt, wasm


def _read(path: str) -> bytes:
    return Path(path).read_bytes()


def _write_atomic(path: str, data: bytes) -> None:
    target = Path(path)
    fd, tmp = tempfile.mkstemp(dir=str(target.parent or "."), prefix=".unbla-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _emit(report: dict) -> None:
    print(json.dumps(report, indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="unbla", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("budgets", help="print raised REA budget preset")
    sub.add_parser("benchmark", help="run synthetic BLA-shield counter benchmark")

    p = sub.add_parser("inspect", help="detect format and BLA indicators (read-only)")
    p.add_argument("input")

    p = sub.add_parser("sealgraph", help="map SHA-256 self-seal references between files")
    p.add_argument("input", help="directory or .asar archive")

    for name in ("wasm", "safetensors", "gguf", "pcap", "beam"):
        p = sub.add_parser(name)
        p.add_argument("input")
        p.add_argument("output")
        if name == "wasm":
            p.add_argument("--dynamic", action="store_true",
                           help="also run the Node WASM trace harness")

    p = sub.add_parser("asar")
    p.add_argument("input")
    p.add_argument("--extract", metavar="DIR", help="extract files into DIR")

    p = sub.add_parser("sqlite")
    p.add_argument("input")
    p.add_argument("output")

    p = sub.add_parser("js")
    p.add_argument("input")
    p.add_argument("--map", dest="map_path", help="source map file to validate")
    p.add_argument("--output", help="write deobfuscated JS here")
    p.add_argument("--dynamic", action="store_true",
                   help="also run the Node JS trace harness (disposable VM only for untrusted code)")

    p = sub.add_parser("tokenopt", help="Ponytail-style token optimizer for AI context")
    token_sub = p.add_subparsers(dest="token_command", required=True)
    tp = token_sub.add_parser("estimate", help="estimate tokens per file")
    tp.add_argument("inputs", nargs="+")
    tp = token_sub.add_parser("pack", help="pack minimal context under a token budget")
    tp.add_argument("inputs", nargs="+")
    tp.add_argument("--budget", type=int, default=8000)
    tp.add_argument("--seen", help="file with already-sent chunk ids (one per line)")
    tp.add_argument("--output", help="write packed markdown here")
    tp = token_sub.add_parser("report", help="summarize a JSON report to key facts")
    tp.add_argument("input")
    tp.add_argument("--output", help="write summary markdown here")

    args = parser.parse_args(argv)

    try:
        if args.command == "budgets":
            print(budgets.preset_json())
            return 0
        if args.command == "benchmark":
            result = benchmark.run_benchmark()
            _emit(result)
            return 0 if result["passed"] == result["total"] else 1
        if args.command == "inspect":
            _emit(inspect_mod.inspect_file(args.input))
            return 0
        if args.command == "sealgraph":
            _emit(sealgraph.seal_graph(args.input))
            return 0

        if args.command == "wasm":
            out, report = wasm.clean_wasm(_read(args.input))
            _write_atomic(args.output, out)
            if args.dynamic:
                report["dynamic"] = dynamic.trace_wasm(args.input)
            _emit(report)
        elif args.command == "safetensors":
            out, report = safetensors.flatten_safetensors(_read(args.input))
            _write_atomic(args.output, out)
            _emit(report)
        elif args.command == "gguf":
            out, report = gguf.flatten_gguf(_read(args.input))
            _write_atomic(args.output, out)
            _emit(report)
        elif args.command == "pcap":
            out, report = pcap.filter_pcap(_read(args.input))
            _write_atomic(args.output, out)
            _emit(report)
        elif args.command == "beam":
            out, report = beam.clean_beam(_read(args.input))
            _write_atomic(args.output, out)
            _emit(report)
        elif args.command == "asar":
            files, report = asar.extract_all(_read(args.input))
            if args.extract:
                report["written"] = asar.write_extracted(files, args.extract)
            report["files"] = sorted(files)
            _emit(report)
        elif args.command == "sqlite":
            _emit(sqlite_clean.clean_sqlite(args.input, args.output))
        elif args.command == "js":
            source = Path(args.input).read_text(errors="replace")
            deobfuscated, inline_report = js.inline_string_decoders(source)
            evaluated, eval_report = js.evaluate_decoders(deobfuscated)
            interpreted, interp_report = js.evaluate_with_interpreter(evaluated)
            cleaned, dead_report = js.strip_dead_branches(interpreted)
            if args.output:
                _write_atomic(args.output, cleaned.encode())
            map_text = Path(args.map_path).read_text(errors="replace") if args.map_path else None
            _emit({
                "deobfuscation": inline_report,
                "decoder_evaluation": eval_report,
                "interpreter_evaluation": interp_report,
                "dead_branches": dead_report,
                "strings": js.extract_strings(cleaned),
                "xor_candidates": js.xor_candidates(source),
                "source_map": js.check_source_map(source, map_text),
                **({"dynamic": dynamic.trace_js(args.input)} if args.dynamic else {}),
            })
        elif args.command == "tokenopt":
            if args.token_command == "estimate":
                inputs = [(path, Path(path).read_text(errors="replace")) for path in args.inputs]
                _emit(tokenopt.estimate_report(inputs))
            elif args.token_command == "pack":
                inputs = [(path, Path(path).read_text(errors="replace")) for path in args.inputs]
                seen = set()
                if args.seen:
                    seen = {line.strip() for line in Path(args.seen).read_text().splitlines()
                            if line.strip()}
                packed, report = tokenopt.pack_context(inputs, budget=args.budget,
                                                        seen_hashes=seen)
                if args.output:
                    _write_atomic(args.output, packed.encode())
                else:
                    report["markdown"] = packed
                _emit(report)
            elif args.token_command == "report":
                raw = Path(args.input).read_text(errors="replace")
                summary = tokenopt.summarize_json(json.loads(raw))
                if args.output:
                    _write_atomic(args.output, summary.encode())
                raw_tokens = tokenopt.estimate_tokens(raw)
                summary_tokens = tokenopt.estimate_tokens(summary)
                _emit({
                    "raw_tokens": raw_tokens,
                    "summary_tokens": summary_tokens,
                    "reduction_pct": round(100 * (1 - summary_tokens / raw_tokens), 1)
                    if raw_tokens else 0.0,
                    **({} if args.output else {"markdown": summary}),
                })
    except (OSError, ValueError) as exc:
        print(f"unbla: error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
