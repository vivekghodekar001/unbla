"""REA budget presets.

BLA's exhaustion shields mostly trip REA's *default* per-call budgets.
REA's own errors name the setting to raise, and most limits accept much
larger values. This module emits a preset that raises every raisable
budget BLA is known to trip, and lists the fixed caps that preprocessing
(not configuration) has to handle.
"""

from __future__ import annotations

import json

# BLA trip -> REA setting that defeats it (values from REA's documented maxima).
RAISED_BUDGETS = {
    "asar.max_header_bytes": 256 * 1024 * 1024,      # BLA pads ASAR header past 16 MiB
    "max_interface_bytes": 512 * 1024 * 1024,        # BLA WASM export decoys vs Wabt cap
    "max_chunks": 100000,                            # BLA BEAM chunk flood vs 64
    "semantic_precision": "high",                    # BLA JS alias/getter/primitive budgets
    "producer_limits.input_bytes": 64 * 1024 * 1024, # BLA EVM densification to 4 MiB
    "uri_limit": 1000000,                            # BLA Flutter pool URI cap
    "token_limit": 1000000,                          # BLA Flutter pool token cap
}

# Caps REA keeps fixed; these need artifact preprocessing (see unbla modules).
FIXED_CAPS = {
    "MODEL_JSON_NESTING (safetensors, 32)": "unbla safetensors flatten",
    "MODEL_METADATA_NESTING (gguf, 32)": "unbla gguf flatten",
    "ELECTRON_FUSE_LIMITS.maximumSentinelsPerSlice (32)": "unbla asar extract (ignore fuse sentinels)",
    "TSHARK_JSON_MAX_BYTES (pcap, 8 MiB)": "unbla pcap filter (drop DNS answer floods)",
    "SQLite virtual-column eval trap": "unbla sqlite clean (copy base columns only)",
    "JS string encryption (holds at 64x budgets)": "unbla js strings + dynamic trace (playbook)",
}


def preset_json() -> str:
    payload = {
        "description": "Raised REA budgets that neutralize BLA exhaustion shields relying on defaults.",
        "budgets": RAISED_BUDGETS,
        "fixed_caps_handled_by_preprocessing": FIXED_CAPS,
    }
    return json.dumps(payload, indent=2)
