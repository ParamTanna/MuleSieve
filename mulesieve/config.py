"""Shared configuration for the demo deployment (one JSON file).

In a real deployment each party has its own configuration and secrets; one
file is used here only so the whole system can be started on one laptop.
"""
from __future__ import annotations

import json
import os
from pathlib import Path


def load(path: str | None = None) -> dict:
    path = path or os.environ.get("MULESIEVE_CONFIG", "demo_state/config.json")
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["_path"] = str(Path(path).resolve())
    return cfg


def state_dir(cfg: dict, name: str) -> Path:
    # MULESIEVE_STATE lets a service on another machine keep its files locally
    p = Path(os.environ.get("MULESIEVE_STATE") or cfg["state_dir"]) / name
    p.mkdir(parents=True, exist_ok=True)
    return p
