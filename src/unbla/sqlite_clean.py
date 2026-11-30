"""SQLite counter: copy real data, never evaluate trap columns.

BLA adds honey tables and generated "trap" columns whose expressions
call unknown functions (e.g. `enclave_unseal_payload()`), so any
analyzer pass that evaluates every column fails. The counter copies
each table's base columns — with their types, defaults and primary
keys — into a clean database using explicit column lists, so trap
expressions are never evaluated. Suspicious table names are reported
(honey candidates) but their base data is still copied: dropping data
on a name guess would lose evidence.
"""

from __future__ import annotations

import re
import sqlite3

KNOWN_FUNCTIONS = {
    "abs", "coalesce", "ifnull", "length", "lower", "upper", "substr",
    "round", "typeof", "hex", "trim", "replace", "instr", "printf",
    "date", "time", "datetime", "julianday", "strftime", "cast",
    "case", "iif", "nullif", "random", "unicode", "char", "glob",
    "like", "regexp", "match", "total", "sum", "count", "avg",
    "min", "max", "group_concat", "json_extract", "json_object",
}
_FUNC_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_SUSPICIOUS_NAME_RE = re.compile(r"honey|decoy|canary|shadow|trap|fake|dummy", re.IGNORECASE)


def _generated_expr(sql: str, column: str) -> str:
    match = re.search(
        rf'"?{re.escape(column)}"?\s+[^,]*?GENERATED\s+ALWAYS\s+AS\s*\((.*)\)\s*(?:STORED|VIRTUAL)',
        sql or "", re.IGNORECASE | re.DOTALL)
    if match:
        return match.group(1)
    match = re.search(rf'"?{re.escape(column)}"?\s+[^,]*?AS\s*\((.*?)\)', sql or "",
                      re.IGNORECASE | re.DOTALL)
    return match.group(1) if match else ""


def _classify_columns(conn: sqlite3.Connection, table: str, sql: str):
    base, traps, benign_generated = [], [], []
    for cid, name, ctype, notnull, default, pk, hidden in conn.execute(
            f'PRAGMA table_xinfo("{table}")'):
        if not hidden:
            base.append((name, ctype or "BLOB", notnull, default, pk))
            continue
        funcs = {f.lower() for f in _FUNC_RE.findall(_generated_expr(sql, name))}
        if funcs - KNOWN_FUNCTIONS:
            traps.append(name)
        else:
            benign_generated.append(name)
    return base, traps, benign_generated


def _column_def(col) -> str:
    name, ctype, notnull, default, pk = col
    parts = [f'"{name}"', ctype]
    if pk:
        parts.append("PRIMARY KEY")
    if notnull:
        parts.append("NOT NULL")
    if default is not None:
        parts.append(f"DEFAULT {default}")
    return " ".join(parts)


def clean_sqlite(src_path: str, dst_path: str) -> dict:
    src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
    dst = sqlite3.connect(dst_path)
    report = {"tables": {}, "trap_columns_dropped": {}, "generated_columns_dropped": {},
              "suspicious_table_names": [], "rows_copied": 0}
    tables = src.execute(
        "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    for table, sql in tables:
        if _SUSPICIOUS_NAME_RE.search(table):
            report["suspicious_table_names"].append(table)
        base, traps, benign = _classify_columns(src, table, sql or "")
        if traps:
            report["trap_columns_dropped"][table] = sorted(traps)
        if benign:
            report["generated_columns_dropped"][table] = sorted(benign)
        if not base:
            report["tables"][table] = {"rows": 0, "skipped": "no base columns"}
            continue
        defs = ", ".join(_column_def(c) for c in base)
        dst.execute(f'CREATE TABLE "{table}" ({defs})')
        col_list = ", ".join(f'"{c[0]}"' for c in base)
        rows = src.execute(f'SELECT {col_list} FROM "{table}"').fetchall()
        if rows:
            placeholders = ", ".join("?" * len(base))
            dst.executemany(f'INSERT INTO "{table}" ({col_list}) VALUES ({placeholders})', rows)
        report["tables"][table] = {"rows": len(rows), "columns": [c[0] for c in base]}
        report["rows_copied"] += len(rows)
    dst.commit()
    quick = dst.execute("PRAGMA quick_check").fetchone()
    report["destination_quick_check"] = quick[0] if quick else "unknown"
    src.close()
    dst.close()
    return report
